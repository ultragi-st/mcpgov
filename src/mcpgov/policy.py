"""Policy schema (`mcpgov.yaml`), workspace hardening, policy tightening, and audit verification."""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import json
import math
import os
import shutil
import sys
import tempfile
import tomllib
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import date, datetime, time
from pathlib import Path
from typing import Any, Literal

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, field_validator

from mcpgov.jsonc import loads_jsonc
from mcpgov.vault import SECRET_HANDLE_RE
from mcpgov.wrap import DEFAULT_DENY_GLOBS, load_policy_dict

_GENESIS_SHA256 = "0" * 64

# Secret dotenv variants. Committed templates (`.env.example`, `.env.sample`,
# `.env.template`, `.env.dist`) are deliberately NOT listed: client deny rules have no
# negation syntax, so a blanket `.env.*` would block routine template edits.
SECRET_DOTENV_NAMES: tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.*.local",
    ".env.production",
    ".env.prod",
    ".env.development",
    ".env.dev",
    ".env.staging",
    ".env.test",
)

DOTENV_TEMPLATE_NAMES: tuple[str, ...] = (
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
)

_CLAUDE_DENY_RULES: tuple[str, ...] = (
    *(f"Read({name})" for name in SECRET_DOTENV_NAMES),
    *(f"Edit({name})" for name in SECRET_DOTENV_NAMES),
    "Read(~/.ssh/**)",
    "Read(~/.aws/**)",
    "Read(~/.kube/**)",
    "Read(.mcpgov/**)",
    "Edit(.mcpgov/**)",
    "Write(.mcpgov/**)",
    "Edit(.claude/**)",
    "Edit(.mcp.json)",
    "Edit(.git/hooks/**)",
    "Edit(.git/config)",
    "Edit(mcpgov.yaml)",
    "Edit(mcpgov.lock.json)",
    "Bash(mcpgov taint reset*)",
    "Bash(mcpgov vault *)",
    "Bash(*mcpgov*taint*reset*)",
    "Bash(*mcpgov*vault*)",
    "Bash(rm *.mcpgov*)",
    "Bash(del *.mcpgov*)",
    "Bash(Remove-Item *.mcpgov*)",
    "Bash(git -c *)",
    "Bash(find * -exec*)",
    "Bash(tar * --checkpoint-action*)",
    "Bash(rm -rf *)",
    "Bash(curl *)",
)

_CLAUDE_DANGEROUS_ALLOWS: frozenset[str] = frozenset(
    {
        "Bash(*)",
        "Bash",
        "*",
        "Edit(.claude/**)",
        "Edit(.mcp.json)",
        "Edit(.git/hooks/**)",
        "Edit(.git/config)",
    }
)

_OPENCODE_DENY_PATHS: tuple[str, ...] = (
    *SECRET_DOTENV_NAMES,
    "~/.ssh/**",
    "~/.aws/**",
    "~/.kube/**",
    ".mcpgov/**",
    ".claude/**",
    ".mcp.json",
    ".git/hooks/**",
    ".git/config",
    "opencode.json*",
    "mcpgov.yaml",
    "mcpgov.lock.json",
)

_OPENCODE_BASH_DENY_RULES: tuple[str, ...] = (
    "*mcpgov*taint*reset*",
    "*mcpgov*vault*",
    "*.mcpgov*",
)

_VSCODE_EDIT_DENY_GLOBS: tuple[str, ...] = (
    *(f"**/{name}" for name in SECRET_DOTENV_NAMES),
    "**/.ssh/**",
    "**/.aws/**",
    "**/.kube/**",
    "**/.mcpgov/**",
    "**/.claude/**",
    "**/.vscode/**",
    "**/.cursor/**",
    "**/.codex/**",
    "**/.mcp.json",
    "**/.git/hooks/**",
    "**/.git/config",
    "**/opencode.json*",
    "**/mcpgov.yaml",
    "**/mcpgov.lock.json",
)

_SECRET_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "SECRET",
        "SECRETS",
        "TOKEN",
        "TOKENS",
        "KEY",
        "KEYS",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "CREDENTIALS",
        "AUTH",
        "PRIVATE",
        "APIKEY",
    }
)


class PolicyDefaults(BaseModel):
    """Global runtime defaults for `mcpgov.yaml`."""

    model_config = ConfigDict(extra="forbid")

    block_sampling: bool = True
    block_elicitation: bool = True
    jail_roots: bool = True
    redact_output_secrets: bool = True
    block_outbound_secrets: bool = True
    allow_jsonrpc_batches: bool = False
    on_tool_hash_drift: Literal["block_tool", "abort_session", "warn"] = "block_tool"
    deny_mode: Literal["tool_error", "jsonrpc_error"] = "tool_error"
    max_frame_bytes: int = Field(default=4_194_304, ge=1024)
    max_calls_per_minute: int = Field(default=120, ge=1)
    deny_globs: list[str] = Field(default_factory=lambda: list(DEFAULT_DENY_GLOBS))
    response_injection_action: Literal["strip", "block", "warn", "off"] = "strip"


class SigningPolicy(BaseModel):
    """Ed25519 audit receipt signing configuration in `mcpgov.yaml`."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    key_path: str | None = None
    require_signatures: bool = False


class TaintPolicy(BaseModel):
    """Cross-server runtime taint tracking and Lethal Trifecta circuit-breaker settings."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["enforce", "warn", "off"] = "enforce"
    state_file: str = ".mcpgov/session_taint.json"
    ttl_seconds: int = Field(default=900, ge=1)
    workspace_reads_are_sensitive: bool = True
    allow_jailed_local_writes: bool = True
    strict: bool = False
    safe_egress_domains: list[str] = Field(default_factory=list)


class ServerPolicy(BaseModel):
    """Per-server policy rules in `mcpgov.yaml`."""

    model_config = ConfigDict(extra="forbid")

    read_only: bool = True
    default_allow_tools: bool = True
    block_outbound_secrets: bool | None = None
    allow_env: list[str] = Field(default_factory=list)
    env_secrets: dict[str, str] = Field(default_factory=dict)
    allow_tools: list[str] = Field(default_factory=list)
    deny_tools: list[str] = Field(default_factory=list)
    arg_rules: dict[str, dict[str, Any]] = Field(default_factory=dict)
    tool_tags: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("allow_env")
    @classmethod
    def _validate_allow_env(cls, value: list[str]) -> list[str]:
        for key in value:
            if not key or "=" in key:
                raise ValueError(
                    "allow_env must list environment variable names only, never key=value secrets"
                )
        return value

    @field_validator("env_secrets")
    @classmethod
    def _validate_env_secrets(cls, value: dict[str, str]) -> dict[str, str]:
        for key, ref in value.items():
            if not key or "=" in key:
                raise ValueError(
                    "env_secrets keys must be environment variable names only, never key=value"
                )
            if not SECRET_HANDLE_RE.fullmatch(ref):
                raise ValueError(
                    f"env_secrets[{key!r}] must use 'mcpgov://secret/<NAME>' handle syntax, "
                    "never plaintext secret values"
                )
        return value


class PolicyConfig(BaseModel):
    """Top-level `mcpgov.yaml` schema (`0.2.0` / `0.3.0` / `0.4.0`)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["0.2.0", "0.3.0", "0.4.0"] = "0.3.0"
    workspace_root: str = "."
    lockfile: str | None = "mcpgov.lock.json"
    audit_log: str | None = ".mcpgov/audit.jsonl"
    vault: str = ".mcpgov/vault.enc.json"
    taint: TaintPolicy = Field(default_factory=TaintPolicy)
    signing: SigningPolicy = Field(default_factory=SigningPolicy)
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    servers: dict[str, ServerPolicy] = Field(default_factory=dict)


class HardenChange(BaseModel):
    """Result of a dry-run or applied workspace hardening modification."""

    model_config = ConfigDict(frozen=True)

    path: Path
    client: str
    changed: bool
    diff: str
    applied: bool
    summary: str


def load_policy(path: Path) -> PolicyConfig:
    """Load and strictly validate `mcpgov.yaml` into a `PolicyConfig` model."""
    raw = load_policy_dict(path)
    return PolicyConfig.model_validate(raw)


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _make_unified_diff(rel_label: str, old_text: str, new_text: str) -> str:
    if old_text == new_text:
        return ""
    lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{rel_label}",
        tofile=f"b/{rel_label}",
    )
    return "".join(lines)


def _fingerprint_stack(target: Path) -> list[str]:
    markers = (
        ("pyproject.toml", "python"),
        ("package.json", "node"),
        ("Cargo.toml", "rust"),
        ("go.mod", "go"),
    )
    detected: list[str] = []
    for fname, stack in markers:
        if (target / fname).exists():
            detected.append(stack)
    return detected


def _extract_server_info(spec: Any) -> dict[str, Any]:
    if isinstance(spec, Mapping):
        name = str(spec.get("name", ""))
        cmd = str(spec.get("command") or "")
        args = [str(a) for a in (spec.get("args") or ())]
        tools = [str(t) for t in (spec.get("tools") or ())]
        env_raw = spec.get("env_keys") or spec.get("env") or ()
        env_iter = env_raw.keys() if isinstance(env_raw, Mapping) else env_raw
        env_keys = sorted(str(k) for k in env_iter)
        caps = [str(c) for c in (spec.get("capabilities") or ())]
    else:
        name = str(getattr(spec, "name", ""))
        cmd = str(getattr(spec, "command", "") or "")
        args = [str(a) for a in (getattr(spec, "args", ()) or ())]
        tools = [str(t) for t in (getattr(spec, "tools", ()) or ())]
        env_keys = sorted(str(k) for k in (getattr(spec, "env_keys", ()) or ()))
        caps = [str(c) for c in (getattr(spec, "capabilities", ()) or ())]
    return {
        "name": name,
        "command": cmd,
        "args": args,
        "tools": tools,
        "env_keys": env_keys,
        "capabilities": caps,
    }


def _discover_config_servers(target: Path) -> list[dict[str, Any]]:
    discovered: dict[str, dict[str, Any]] = {}
    json_configs = (
        target / ".mcp.json",
        target / "mcp.json",
        target / ".cursor" / "mcp.json",
        target / ".vscode" / "mcp.json",
        target / ".roo" / "mcp.json",
        target / ".gemini" / "settings.json",
        target / "opencode.json",
    )
    for cfg_path in json_configs:
        if not cfg_path.is_file():
            continue
        try:
            data = loads_jsonc(cfg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        for container_key in ("mcpServers", "servers", "mcp"):
            section = data.get(container_key)
            if not isinstance(section, dict):
                continue
            for srv_name, entry in section.items():
                if not isinstance(srv_name, str) or not isinstance(entry, dict):
                    continue
                if srv_name in discovered:
                    continue
                env_map = entry.get("env") or entry.get("environment")
                env_keys = sorted(str(k) for k in env_map) if isinstance(env_map, Mapping) else []
                raw_cmd = entry.get("command")
                if isinstance(raw_cmd, list) and raw_cmd:
                    cmd = str(raw_cmd[0])
                    args = [str(a) for a in raw_cmd[1:]]
                else:
                    cmd = str(raw_cmd or "")
                    args = [str(a) for a in (entry.get("args") or ())]
                discovered[srv_name] = {
                    "name": srv_name,
                    "command": cmd,
                    "args": args,
                    "tools": [],
                    "env_keys": env_keys,
                    "capabilities": [],
                }

    codex_toml = target / ".codex" / "config.toml"
    if codex_toml.is_file():
        try:
            cdata = tomllib.loads(codex_toml.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            cdata = {}
        mcp_servers = cdata.get("mcp_servers")
        if isinstance(mcp_servers, dict):
            for srv_name, entry in mcp_servers.items():
                if (
                    isinstance(srv_name, str)
                    and isinstance(entry, dict)
                    and srv_name not in discovered
                ):
                    env_map = entry.get("env")
                    env_keys = (
                        sorted(str(k) for k in env_map) if isinstance(env_map, Mapping) else []
                    )
                    discovered[srv_name] = {
                        "name": srv_name,
                        "command": str(entry.get("command") or ""),
                        "args": [str(a) for a in (entry.get("args") or ())],
                        "tools": [],
                        "env_keys": env_keys,
                        "capabilities": [],
                    }
    return [discovered[k] for k in sorted(discovered)]


_FS_SERVER_TOKENS: tuple[str, ...] = ("filesystem", "fs_", "file", "repo", "workspace")


def _server_haystack(info: Mapping[str, Any]) -> str:
    return " ".join(
        [
            str(info.get("name", "")),
            str(info.get("command", "")),
            " ".join(info.get("args") or ()),
            " ".join(info.get("capabilities") or ()),
        ]
    ).lower()


def _infer_arg_rules(info: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    haystack = _server_haystack(info)
    wildcard_rules: dict[str, Any] = {}
    if any(tok in haystack for tok in _FS_SERVER_TOKENS):
        wildcard_rules["path_jail"] = {
            "fields": ["path", "file_path", "uri"],
            "allowed_roots": ["."],
        }
    if any(
        tok in haystack for tok in ("postgres", "sqlite", "mysql", "sql", "db_access", "database")
    ):
        wildcard_rules["sql_read_only"] = {"fields": ["sql", "query"]}
    if any(tok in haystack for tok in ("git", "shell", "bash", "exec_shell", "terminal", "cmd")):
        wildcard_rules["no_shell_meta"] = {"fields": ["command", "cmd", "args"]}
    if any(tok in haystack for tok in ("fetch", "http", "web", "browser", "net_egress")):
        wildcard_rules["url_allow_domains"] = {
            "fields": ["url", "uri"],
            "allowed_domains": [],
            "allow_any_public_domain": False,
            "allow_http_localhost": False,
        }
    if not wildcard_rules:
        wildcard_rules["path_jail"] = {
            "fields": ["path", "file_path", "uri"],
            "allowed_roots": ["."],
        }
    return {"*": wildcard_rules}


def _is_non_secret_env_name(name: str) -> bool:
    tokens = [tok for tok in name.upper().split("_") if tok]
    for tok in tokens:
        if tok in _SECRET_KEY_TOKENS or tok.endswith(("KEY", "TOKEN", "SECRET", "PASSWD")):
            return False
    return True


def _has_fs_write_signal(info: Mapping[str, Any]) -> bool:
    """Strict filesystem-server signal used before enabling writes by default.

    Stricter than the path_jail inference: the server's own name (or a ``filesystem``
    package argument) must say it is a filesystem/repo server, or static analysis must have
    found ``fs_write``. Merely reading files (``fs_read``) or an install path that happens to
    contain ``file`` (e.g. ``profile``) does not qualify.
    """
    name = str(info.get("name", "")).lower()
    name_tokens = set(name.replace("-", "_").replace(".", "_").replace("/", "_").split("_"))
    if "fs" in name_tokens or any(
        tok in name for tok in ("filesystem", "file", "repo", "workspace")
    ):
        return True
    args = " ".join(str(a) for a in (info.get("args") or ())).lower()
    if "filesystem" in args:
        return True
    return "fs_write" in {str(c).lower() for c in (info.get("capabilities") or ())}


def _is_workspace_jailed_fs_server(
    info: Mapping[str, Any], arg_rules: Mapping[str, Mapping[str, Any]]
) -> bool:
    """True for filesystem-style servers whose inferred path_jail confines them to `.`.

    The generic fallback path_jail given to unrecognized servers does not qualify: for a
    SaaS/API server the jail constrains nothing, so it keeps ``read_only: true``. Servers that
    also show database, shell or network traits (any other inferred arg rule) stay read-only
    too, because the jail does not constrain e.g. a ``drop_table`` or ``exec`` tool.
    """
    if not _has_fs_write_signal(info):
        return False
    wildcard = arg_rules.get("*") or {}
    if set(wildcard) != {"path_jail"}:
        return False
    jail = wildcard.get("path_jail")
    return isinstance(jail, Mapping) and list(jail.get("allowed_roots") or ()) == ["."]


_TAINT_GUIDANCE_COMMENT: tuple[str, ...] = (
    "# taint: Lethal Trifecta breaker. With workspace_reads_are_sensitive: true, reading a",
    "# workspace file marks the session SENSITIVE and a fetch marks it UNTRUSTED; further",
    "# egress is then refused for ttl_seconds. Hosts listed in safe_egress_domains may still",
    "# be reached by repeated read-only lookups after local reads, e.g.:",
    "#   safe_egress_domains:",
    "#   - docs.python.org",
    "#   - developer.mozilla.org",
    "# Agents cannot run 'mcpgov taint reset' (it is denied in client configs); run it",
    "# from your own terminal.",
)


def _find_arg_rule(
    arg_rules: Mapping[str, Any], rule_name: str
) -> tuple[str, Mapping[str, Any]] | None:
    keys = sorted(arg_rules, key=lambda k: (k != "*", str(k)))
    for key in keys:
        rules = arg_rules.get(key)
        if isinstance(rules, Mapping):
            rule = rules.get(rule_name)
            if isinstance(rule, Mapping):
                return str(key), rule
    return None


def describe_server_posture(name: str, cfg: Mapping[str, Any]) -> list[str]:
    """Describe a server policy's effective write/egress posture in plain ASCII words.

    Each line names the `mcpgov.yaml` key that controls it, so users know what to edit.
    """
    lines: list[str] = []
    srv_key = f"servers.{name}"
    raw_rules = cfg.get("arg_rules")
    arg_rules: Mapping[str, Any] = raw_rules if isinstance(raw_rules, Mapping) else {}
    jail = _find_arg_rule(arg_rules, "path_jail")
    if bool(cfg.get("read_only", True)):
        lines.append(
            f"{name}: read-only; write/destructive tools are hidden and denied "
            f"-> set {srv_key}.read_only: false to allow writes"
        )
    elif jail is not None:
        roots = [str(r) for r in (jail[1].get("allowed_roots") or ())]
        where = "inside workspace" if roots == ["."] else f"inside {', '.join(roots) or '?'}"
        lines.append(
            f"{name}: writes allowed {where} only, secrets still blocked by "
            f"defaults.deny_globs ({srv_key}.read_only)"
        )
    else:
        lines.append(f"{name}: writes allowed with no path jail ({srv_key}.read_only)")

    url = _find_arg_rule(arg_rules, "url_allow_domains")
    if url is not None:
        rule_key, rule = url
        rule_path = f"{srv_key}.arg_rules['{rule_key}'].url_allow_domains"
        domains = [str(d) for d in (rule.get("allowed_domains") or ())]
        if rule.get("allow_any_public_domain"):
            lines.append(
                f"{name}: egress to any public domain ({rule_path}.allow_any_public_domain)"
            )
        elif not domains:
            lines.append(f"{name}: no domains allowed yet -> edit {rule_path}.allowed_domains")
        else:
            lines.append(
                f"{name}: egress limited to {', '.join(domains)} ({rule_path}.allowed_domains)"
            )
    if _find_arg_rule(arg_rules, "sql_read_only") is not None:
        lines.append(f"{name}: SQL limited to read-only statements (sql_read_only)")
    if _find_arg_rule(arg_rules, "no_shell_meta") is not None:
        lines.append(f"{name}: shell metacharacters rejected in command args (no_shell_meta)")
    if cfg.get("block_outbound_secrets") is False:
        lines.append(
            f"{name}: outbound plaintext-credential blocking disabled "
            f"({srv_key}.block_outbound_secrets)"
        )
    return lines


def init_policy(target: Path, server_specs: Sequence[Any] = ()) -> str:
    """Fingerprint project stack and MCP servers to generate a clean commented `mcpgov.yaml`."""
    target_dir = target.resolve()
    stacks = _fingerprint_stack(target_dir)
    stack_label = ", ".join(stacks) if stacks else "generic"

    infos: list[dict[str, Any]]
    if server_specs:
        infos = [_extract_server_info(s) for s in server_specs]
        infos = [i for i in infos if i["name"]]
        infos.sort(key=lambda i: str(i["name"]))
    else:
        infos = _discover_config_servers(target_dir)

    servers_dict: dict[str, dict[str, Any]] = {}
    env_comments: dict[str, list[str]] = {}
    for info in infos:
        name = str(info["name"])
        raw_env_keys = [str(k) for k in info.get("env_keys") or () if k and "=" not in str(k)]
        safe_env = [k for k in raw_env_keys if _is_non_secret_env_name(k)]
        secret_env = [k for k in raw_env_keys if not _is_non_secret_env_name(k)]
        if secret_env:
            env_comments[name] = secret_env
        arg_rules = _infer_arg_rules(info)
        servers_dict[name] = {
            # Filesystem-style servers are confined to the workspace by path_jail +
            # defaults.deny_globs, so writes stay enabled; everything else starts read-only.
            "read_only": not _is_workspace_jailed_fs_server(info, arg_rules),
            "allow_env": safe_env,
            "allow_tools": list(info.get("tools") or ()),
            "deny_tools": [],
            "arg_rules": arg_rules,
        }

    model = PolicyConfig(
        schema_version="0.3.0",
        workspace_root=".",
        lockfile="mcpgov.lock.json",
        audit_log=".mcpgov/audit.jsonl",
        vault=".mcpgov/vault.enc.json",
        taint=TaintPolicy(),
        defaults=PolicyDefaults(),
        servers={k: ServerPolicy.model_validate(v) for k, v in servers_dict.items()},
    )
    dumped = model.model_dump(mode="json")
    for srv_dump in (dumped.get("servers") or {}).values():
        # Unset per-server override means "inherit defaults.block_outbound_secrets"; omit it.
        if isinstance(srv_dump, dict) and srv_dump.get("block_outbound_secrets") is None:
            srv_dump.pop("block_outbound_secrets", None)

    header_lines = [
        "# mcpgov runtime enforcement policy (schema v0.3.0)",
        f"# Detected project stack: {stack_label}",
        "# Review server allow_tools / allow_env / read_only and egress allowlists below.",
        "# Never embed secret values in this file; allow_env accepts variable names only.",
    ]
    for srv_name, secret_keys in sorted(env_comments.items()):
        header_lines.append(
            f"# NOTE: Server {srv_name!r} references secret env key(s) "
            f"{', '.join(secret_keys)} (add to allow_env only if required)."
        )

    top_level = {k: v for k, v in dumped.items() if k != "servers"}
    top_text: str = yaml.safe_dump(top_level, sort_keys=False, default_flow_style=False)
    top_lines: list[str] = []
    for line in top_text.splitlines():
        if line == "taint:":
            top_lines.extend(_TAINT_GUIDANCE_COMMENT)
        top_lines.append(line)

    server_lines: list[str] = []
    servers_out = dumped.get("servers") or {}
    if not servers_out:
        server_lines.append("servers: {}")
    else:
        server_lines.append("servers:")
        for srv_name, srv_cfg in servers_out.items():
            for posture in describe_server_posture(str(srv_name), srv_cfg):
                safe_posture = posture.replace("\r", " ").replace("\n", " ")
                server_lines.append(f"  # {safe_posture}")
            chunk: str = yaml.safe_dump(
                {srv_name: srv_cfg}, sort_keys=False, default_flow_style=False
            )
            server_lines.extend(f"  {line}" for line in chunk.splitlines())

    return "\n".join([*header_lines, *top_lines, *server_lines]) + "\n"


def _load_json_dict(path: Path) -> tuple[str, dict[str, Any]]:
    if not path.exists():
        return "", {}
    old_text = path.read_text(encoding="utf-8")
    if not old_text.strip():
        return old_text, {}
    parsed = loads_jsonc(old_text)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return old_text, parsed


def _canonical_json_text(data: Mapping[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _harden_claude(target: Path, write: bool) -> HardenChange:
    path = target / ".claude" / "settings.json"
    old_text, data = _load_json_dict(path)
    updated = json.loads(json.dumps(data))

    perms = updated.get("permissions")
    if not isinstance(perms, dict):
        perms = {}
    updated["permissions"] = perms

    existing_deny = perms.get("deny")
    deny_list: list[str] = (
        [str(x) for x in existing_deny] if isinstance(existing_deny, list) else []
    )
    for rule in _CLAUDE_DENY_RULES:
        if rule not in deny_list:
            deny_list.append(rule)
    perms["deny"] = deny_list

    existing_allow = perms.get("allow")
    if isinstance(existing_allow, list):
        perms["allow"] = [str(x) for x in existing_allow if str(x) not in _CLAUDE_DANGEROUS_ALLOWS]

    unsafe_modes = frozenset({"bypassPermissions", "auto", "dontAsk"})
    if perms.get("defaultMode") in unsafe_modes:
        perms["defaultMode"] = "default"
    if updated.get("defaultMode") in unsafe_modes:
        updated["defaultMode"] = "default"

    perms["disableBypassPermissionsMode"] = "disable"
    updated.pop("disableBypassPermissionsMode", None)
    updated["enableAllProjectMcpServers"] = False

    sandbox = updated.get("sandbox")
    if not isinstance(sandbox, dict):
        sandbox = {}
    sandbox["enabled"] = True
    updated["sandbox"] = sandbox

    new_text = _canonical_json_text(updated)
    diff = _make_unified_diff(".claude/settings.json", old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        _atomic_write_text(path, new_text)
        applied = True
    return HardenChange(
        path=path,
        client="claude",
        changed=changed,
        diff=diff,
        applied=applied,
        summary="Hardened .claude/settings.json permissions, sandbox, and MCP auto-enable flags",
    )


def _harden_opencode(target: Path, write: bool) -> HardenChange:
    path = target / "opencode.json"
    old_text, data = _load_json_dict(path)
    updated = json.loads(json.dumps(data))

    perm = updated.get("permission")
    if not isinstance(perm, dict):
        perm = {}
    updated["permission"] = perm

    perm["*"] = "ask"

    existing_bash = perm.get("bash")
    if existing_bash != "deny":
        bash_map: dict[str, str] = {}
        if isinstance(existing_bash, dict):
            if "*" not in existing_bash:
                bash_map["*"] = "ask"
            for k, v in existing_bash.items():
                key_s = str(k)
                val_s = str(v)
                if key_s == "*" and val_s == "allow":
                    bash_map["*"] = "ask"
                else:
                    bash_map[key_s] = val_s
        else:
            bash_map["*"] = "ask"
        for deny_pat in _OPENCODE_BASH_DENY_RULES:
            bash_map.pop(deny_pat, None)
            bash_map[deny_pat] = "deny"
        perm["bash"] = bash_map

    existing_webfetch = perm.get("webfetch")
    if existing_webfetch in (None, "allow"):
        perm["webfetch"] = "ask"
    elif isinstance(existing_webfetch, dict) and existing_webfetch.get("*") in (None, "allow"):
        existing_webfetch["*"] = "ask"

    for fs_key in ("read", "edit"):
        existing_fs = perm.get(fs_key)
        fs_map: dict[str, str] = {}
        if isinstance(existing_fs, dict):
            for k, v in existing_fs.items():
                fs_map[str(k)] = str(v)
        if fs_map.get("*") in (None, "allow"):
            fs_map["*"] = "ask"
        for deny_pat in _OPENCODE_DENY_PATHS:
            fs_map[deny_pat] = "deny"
        perm[fs_key] = fs_map

    perm["external_directory"] = "deny"

    new_text = _canonical_json_text(updated)
    diff = _make_unified_diff("opencode.json", old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        _atomic_write_text(path, new_text)
        applied = True
    return HardenChange(
        path=path,
        client="opencode",
        changed=changed,
        diff=diff,
        applied=applied,
        summary="Hardened opencode.json permissions, secret denies, and external_directory",
    )


def _format_toml_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if math.isnan(val):
            return "nan"
        if math.isinf(val):
            return "inf" if val > 0 else "-inf"
        return repr(val)
    if isinstance(val, datetime):
        return val.isoformat().replace("+00:00", "Z")
    if isinstance(val, (date, time)):
        return val.isoformat()
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, Mapping):
        inner = ", ".join(
            f"{_format_toml_key(str(k))} = {_format_toml_value(v)}" for k, v in val.items()
        )
        return "{" + inner + "}"
    if isinstance(val, list):
        return "[" + ", ".join(_format_toml_value(item) for item in val) + "]"
    raise TypeError(f"Unsupported TOML value type: {type(val).__name__}")


def _format_toml_key(key: str) -> str:
    if key and all(c.isalnum() or c in ("_", "-") for c in key):
        return key
    return json.dumps(key, ensure_ascii=False)


def _is_array_of_tables(val: Any) -> bool:
    return isinstance(val, list) and len(val) > 0 and all(isinstance(x, Mapping) for x in val)


def _dump_toml(data: Mapping[str, Any]) -> str:
    lines: list[str] = []

    def _emit_table(
        mapping: Mapping[str, Any],
        prefix: tuple[str, ...],
        *,
        is_array_item: bool = False,
    ) -> None:
        scalars: list[tuple[str, Any]] = []
        subtables: list[tuple[str, Mapping[str, Any]]] = []
        array_tables: list[tuple[str, list[Mapping[str, Any]]]] = []
        for k, v in mapping.items():
            if isinstance(v, Mapping):
                subtables.append((str(k), v))
            elif _is_array_of_tables(v):
                array_tables.append((str(k), v))
            else:
                scalars.append((str(k), v))
        if prefix:
            header = ".".join(_format_toml_key(p) for p in prefix)
            if lines and lines[-1] != "":
                lines.append("")
            lines.append(f"[[{header}]]" if is_array_item else f"[{header}]")
        for k, v in scalars:
            lines.append(f"{_format_toml_key(k)} = {_format_toml_value(v)}")
        for k, sub in subtables:
            _emit_table(sub, (*prefix, k), is_array_item=False)
        for k, items in array_tables:
            for item in items:
                _emit_table(item, (*prefix, k), is_array_item=True)

    _emit_table(data, ())
    return "\n".join(lines).rstrip() + "\n"


_CODEX_UNSAFE_APPROVAL_POLICIES: frozenset[str | None] = frozenset(
    {None, "never", "untrusted", "on-failure", "full-auto"}
)


def _harden_codex_permissions_table(perms: dict[str, Any]) -> None:
    dict_subtables: list[dict[str, Any]] = []
    for perm_val in perms.values():
        if isinstance(perm_val, dict):
            dict_subtables.append(perm_val)
            if perm_val.get("network") is True:
                perm_val["network"] = False
    if dict_subtables:
        if not any("network" in sub for sub in dict_subtables):
            dict_subtables[0]["network"] = False
    else:
        perms["default"] = {"network": False}


def _harden_codex(target: Path, write: bool) -> HardenChange:
    path = target / ".codex" / "config.toml"
    old_text = path.read_text(encoding="utf-8") if path.exists() else ""
    data: dict[str, Any] = tomllib.loads(old_text) if old_text.strip() else {}

    policy_val = data.get("approval_policy")
    if policy_val in _CODEX_UNSAFE_APPROVAL_POLICIES:
        data["approval_policy"] = "on-request"

    if isinstance(data.get("permissions"), dict):
        data.pop("sandbox_mode", None)
        data.pop("sandbox_workspace_write", None)
        _harden_codex_permissions_table(data["permissions"])
    else:
        sandbox_val = data.get("sandbox_mode")
        if sandbox_val in (None, "danger-full-access"):
            data["sandbox_mode"] = "workspace-write"

        sww = data.get("sandbox_workspace_write")
        if not isinstance(sww, dict):
            sww = {}
        sww["network_access"] = False
        data["sandbox_workspace_write"] = sww

    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for prof_val in profiles.values():
            if not isinstance(prof_val, dict):
                continue
            if (
                "approval_policy" in prof_val
                and prof_val.get("approval_policy") in _CODEX_UNSAFE_APPROVAL_POLICIES
            ):
                prof_val["approval_policy"] = "on-request"
            if isinstance(prof_val.get("permissions"), dict):
                prof_val.pop("sandbox_mode", None)
                prof_val.pop("sandbox_workspace_write", None)
                _harden_codex_permissions_table(prof_val["permissions"])
            elif prof_val.get("sandbox_mode") == "danger-full-access":
                prof_val["sandbox_mode"] = "workspace-write"

    new_text = _dump_toml(data)
    diff = _make_unified_diff(".codex/config.toml", old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        _atomic_write_text(path, new_text)
        applied = True
    return HardenChange(
        path=path,
        client="codex",
        changed=changed,
        diff=diff,
        applied=applied,
        summary="Hardened .codex/config.toml approval_policy, sandbox/permissions, and network",
    )


def _harden_vscode(target: Path, write: bool) -> HardenChange:
    path = target / ".vscode" / "settings.json"
    old_text, data = _load_json_dict(path)
    updated = json.loads(json.dumps(data))

    updated["chat.tools.global.autoApprove"] = False
    updated["chat.agent.sandbox.enabled"] = True

    edits_map = updated.get("chat.tools.edits.autoApprove")
    if not isinstance(edits_map, dict):
        edits_map = {}
    for glob_pat in _VSCODE_EDIT_DENY_GLOBS:
        edits_map[glob_pat] = False
    updated["chat.tools.edits.autoApprove"] = edits_map

    new_text = _canonical_json_text(updated)
    diff = _make_unified_diff(".vscode/settings.json", old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        _atomic_write_text(path, new_text)
        applied = True
    return HardenChange(
        path=path,
        client="vscode",
        changed=changed,
        diff=diff,
        applied=applied,
        summary="Hardened .vscode/settings.json agent sandbox and autoApprove restrictions",
    )


def _is_already_wrapped(cmd: str, args: Sequence[str]) -> bool:
    stem = Path(cmd.replace("\\", "/")).stem.lower()
    if stem == "mcpgov" and len(args) >= 1 and args[0] == "wrap":
        return True
    return len(args) >= 3 and args[0] == "-m" and args[1] == "mcpgov" and args[2] == "wrap"


def _active_venv_dirs() -> tuple[Path, ...]:
    """Return active virtualenv prefixes, whose scripts dir is on PATH only via activation."""
    dirs: list[Path] = []
    if sys.prefix != sys.base_prefix:
        dirs.append(Path(sys.prefix))
    venv_env = os.environ.get("VIRTUAL_ENV")
    if venv_env:
        dirs.append(Path(venv_env))
    resolved: list[Path] = []
    for d in dirs:
        with contextlib.suppress(OSError):
            resolved.append(d.resolve())
    return tuple(resolved)


def mcpgov_on_user_path() -> bool:
    """Return True if a bare ``mcpgov`` resolves on PATH outside an activated virtualenv.

    MCP clients (Claude Code, Cursor, VS Code, ...) launch servers with the user's login
    environment, not with the ``uv run`` / activated-venv PATH that ``mcpgov setup`` itself
    runs under. A ``mcpgov`` that is only reachable through the active venv's scripts dir
    would therefore fail to start with ``FileNotFoundError``.
    """
    venv_dirs = _active_venv_dirs()
    entries: list[str] = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry.strip():
            continue
        try:
            resolved = Path(entry).resolve()
        except OSError:
            continue
        if any(resolved == v or resolved.is_relative_to(v) for v in venv_dirs):
            continue
        entries.append(entry)
    return shutil.which("mcpgov", path=os.pathsep.join(entries)) is not None


def mcpgov_launcher() -> list[str]:
    """Return the argv prefix used to launch ``mcpgov`` from client MCP configs.

    Bare ``mcpgov`` when it is installed on the user's PATH (e.g. ``uv tool install``);
    otherwise the absolute interpreter running setup with ``-m mcpgov``.
    """
    if mcpgov_on_user_path():
        return ["mcpgov"]
    return [str(Path(sys.executable).resolve()), "-m", "mcpgov"]


def _repair_wrapped_launcher(
    cmd: str, args: Sequence[str], launch: Sequence[str]
) -> list[str] | None:
    """Return a repaired argv for an already-wrapped entry whose launcher cannot start.

    Only two provably broken shapes are rewritten, so hand-written launchers are kept:
    a bare ``mcpgov`` when ``mcpgov`` is not on the user's PATH (``launch`` is the
    interpreter fallback), and an absolute ``<python> -m mcpgov`` whose interpreter no
    longer exists. Returns ``None`` when the entry should be left untouched.
    """
    if args and args[0] == "wrap":
        tail = list(args)
        broken = cmd.strip().lower() in {"mcpgov", "mcpgov.exe"} and list(launch) != ["mcpgov"]
    else:
        tail = list(args[2:])
        cmd_path = Path(cmd)
        broken = cmd_path.is_absolute() and not cmd_path.exists()
    if not broken:
        return None
    return [*launch, *tail]


def _wrap_stdio_server_entry(
    srv_name: str,
    entry: dict[str, Any],
    policy_path: str,
    *,
    allow_list_command: bool = False,
    launcher: Sequence[str] = ("mcpgov",),
) -> bool:
    if entry.get("url") and not entry.get("command"):
        return False
    launch = [str(tok) for tok in launcher] or ["mcpgov"]
    wrap_args = ["wrap", "--policy", policy_path, "--server", srv_name, "--"]
    raw_cmd = entry.get("command")
    if allow_list_command and isinstance(raw_cmd, list) and raw_cmd:
        cmd_tokens = [str(item) for item in raw_cmd if item is not None]
        if not cmd_tokens or not cmd_tokens[0].strip():
            return False
        cmd_str = cmd_tokens[0].strip()
        extra_args = [str(a) for a in (entry.get("args") or ())]
        rest_args = [*cmd_tokens[1:], *extra_args]
        if _is_already_wrapped(cmd_str, rest_args):
            repaired = _repair_wrapped_launcher(cmd_str, rest_args, launch)
            if repaired is None:
                return False
            entry["command"] = repaired
            entry.pop("args", None)
            return True
        entry["command"] = [*launch, *wrap_args, cmd_str, *rest_args]
        entry.pop("args", None)
        return True

    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        return False
    raw_args = [str(a) for a in (entry.get("args") or ())]
    if _is_already_wrapped(raw_cmd, raw_args):
        repaired = _repair_wrapped_launcher(raw_cmd, raw_args, launch)
        if repaired is None:
            return False
        entry["command"] = repaired[0]
        entry["args"] = repaired[1:]
        return True
    entry["command"] = launch[0]
    entry["args"] = [*launch[1:], *wrap_args, raw_cmd, *raw_args]
    return True


def _wrap_stdio_configs(
    target: Path,
    policy_path: str,
    write: bool,
    launcher: Sequence[str] = ("mcpgov",),
) -> list[HardenChange]:
    changes: list[HardenChange] = []
    json_candidates: tuple[tuple[str, tuple[str, ...], bool], ...] = (
        (".mcp.json", ("mcpServers", "servers"), False),
        ("mcp.json", ("mcpServers", "servers"), False),
        (".cursor/mcp.json", ("mcpServers", "servers"), False),
        (".vscode/mcp.json", ("servers", "mcpServers"), False),
        (".roo/mcp.json", ("mcpServers", "servers"), False),
        (".gemini/settings.json", ("mcpServers",), False),
        ("opencode.json", ("mcp", "mcpServers"), True),
    )
    for rel, container_keys, allow_list_cmd in json_candidates:
        cfg_path = target / rel
        if not cfg_path.is_file():
            continue
        old_text, data = _load_json_dict(cfg_path)
        updated = json.loads(json.dumps(data))
        servers: dict[str, Any] | None = None
        for key in container_keys:
            candidate = updated.get(key)
            if isinstance(candidate, dict):
                servers = candidate
                break
        if servers is None:
            continue

        wrapped_names: list[str] = []
        for srv_name, entry in servers.items():
            if not isinstance(entry, dict):
                continue
            if _wrap_stdio_server_entry(
                str(srv_name),
                entry,
                policy_path,
                allow_list_command=allow_list_cmd,
                launcher=launcher,
            ):
                wrapped_names.append(str(srv_name))

        if not wrapped_names:
            changes.append(
                HardenChange(
                    path=cfg_path,
                    client="mcp-wrap",
                    changed=False,
                    diff="",
                    applied=False,
                    summary=f"All stdio MCP servers in {rel} already wrapped",
                )
            )
            continue

        new_text = _canonical_json_text(updated)
        diff = _make_unified_diff(rel, old_text, new_text)
        changed = bool(diff)
        applied = False
        if changed and write:
            _atomic_write_text(cfg_path, new_text)
            applied = True
        changes.append(
            HardenChange(
                path=cfg_path,
                client="mcp-wrap",
                changed=changed,
                diff=diff,
                applied=applied,
                summary=f"Wrapped stdio MCP server(s) in {rel}: {', '.join(wrapped_names)}",
            )
        )

    codex_rel = ".codex/config.toml"
    codex_path = target / codex_rel
    if codex_path.is_file():
        old_toml = codex_path.read_text(encoding="utf-8")
        if old_toml.strip():
            cdata: dict[str, Any] = tomllib.loads(old_toml)
            codex_servers = cdata.get("mcp_servers")
            if not isinstance(codex_servers, dict):
                alt_codex = cdata.get("mcpServers")
                codex_servers = alt_codex if isinstance(alt_codex, dict) else None
            if isinstance(codex_servers, dict):
                wrapped_codex: list[str] = []
                for srv_name, entry in codex_servers.items():
                    if not isinstance(entry, dict):
                        continue
                    if _wrap_stdio_server_entry(
                        str(srv_name),
                        entry,
                        policy_path,
                        allow_list_command=False,
                        launcher=launcher,
                    ):
                        wrapped_codex.append(str(srv_name))

                if not wrapped_codex:
                    changes.append(
                        HardenChange(
                            path=codex_path,
                            client="mcp-wrap",
                            changed=False,
                            diff="",
                            applied=False,
                            summary=f"All stdio MCP servers in {codex_rel} already wrapped",
                        )
                    )
                else:
                    new_toml = _dump_toml(cdata)
                    diff = _make_unified_diff(codex_rel, old_toml, new_toml)
                    changed = bool(diff)
                    applied = False
                    if changed and write:
                        _atomic_write_text(codex_path, new_toml)
                        applied = True
                    changes.append(
                        HardenChange(
                            path=codex_path,
                            client="mcp-wrap",
                            changed=changed,
                            diff=diff,
                            applied=applied,
                            summary=(
                                f"Wrapped stdio MCP server(s) in {codex_rel}: "
                                f"{', '.join(wrapped_codex)}"
                            ),
                        )
                    )
    return changes


def plan_client_rule_additions(target: Path, clients: Sequence[str]) -> dict[str, list[str]]:
    """Return the client permission rules that hardening would add (or strip), per client.

    Keys are human labels such as ``"claude permissions.deny"``; values list the exact rule
    strings, so `mcpgov setup` can print every rule it adds instead of adding them silently.
    """
    target_dir = target.resolve()
    plan: dict[str, list[str]] = {}

    def _load(rel: str) -> dict[str, Any]:
        try:
            return _load_json_dict(target_dir / rel)[1]
        except (OSError, ValueError):
            return {}

    def _add(label: str, rule: str) -> None:
        bucket = plan.setdefault(label, [])
        if rule not in bucket:
            bucket.append(rule)

    for client in dict.fromkeys(c.strip().lower() for c in clients):
        if client == "claude":
            data = _load(".claude/settings.json")
            raw_perms = data.get("permissions")
            perms: dict[str, Any] = raw_perms if isinstance(raw_perms, dict) else {}
            raw_deny = perms.get("deny")
            existing = {str(x) for x in raw_deny} if isinstance(raw_deny, list) else set()
            for rule in _CLAUDE_DENY_RULES:
                if rule not in existing:
                    _add("claude permissions.deny", rule)
            raw_allow = perms.get("allow")
            if isinstance(raw_allow, list):
                for item in raw_allow:
                    if str(item) in _CLAUDE_DANGEROUS_ALLOWS:
                        _add("claude permissions.allow removed", str(item))
        elif client == "opencode":
            data = _load("opencode.json")
            raw_perm = data.get("permission")
            perm: dict[str, Any] = raw_perm if isinstance(raw_perm, dict) else {}
            for fs_key in ("read", "edit"):
                raw_fs = perm.get(fs_key)
                fs_map: dict[str, Any] = raw_fs if isinstance(raw_fs, dict) else {}
                for pat in _OPENCODE_DENY_PATHS:
                    if fs_map.get(pat) != "deny":
                        _add(f"opencode permission.{fs_key} deny", pat)
            bash = perm.get("bash")
            if bash != "deny":
                bash_map = bash if isinstance(bash, dict) else {}
                for pat in _OPENCODE_BASH_DENY_RULES:
                    if bash_map.get(pat) != "deny":
                        _add("opencode permission.bash deny", pat)
        elif client == "vscode":
            data = _load(".vscode/settings.json")
            raw_edits = data.get("chat.tools.edits.autoApprove")
            edits = raw_edits if isinstance(raw_edits, dict) else {}
            for glob_pat in _VSCODE_EDIT_DENY_GLOBS:
                if edits.get(glob_pat) is not False:
                    _add("vscode chat.tools.edits.autoApprove=false", glob_pat)
    return plan


def harden_workspace(
    target: Path,
    clients: Sequence[str] = ("claude", "opencode", "codex", "vscode"),
    policy_path: str = "mcpgov.yaml",
    wrap_stdio: bool = False,
    write: bool = False,
    launcher: Sequence[str] | None = None,
) -> list[HardenChange]:
    """Generate unified diffs (and optionally apply atomically) for client hardening.

    ``launcher`` is the argv prefix used for wrapped stdio servers; by default it is
    resolved with :func:`mcpgov_launcher` (bare ``mcpgov`` when on PATH, otherwise
    ``<python> -m mcpgov``).
    """
    target_dir = target.resolve()
    handlers = {
        "claude": _harden_claude,
        "opencode": _harden_opencode,
        "codex": _harden_codex,
        "vscode": _harden_vscode,
    }
    changes: list[HardenChange] = []
    seen: set[str] = set()
    for client in clients:
        key = client.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        handler = handlers.get(key)
        if handler is None:
            valid = ", ".join(sorted(handlers))
            raise ValueError(f"Unsupported client {client!r}. Valid choices: {valid}")
        changes.append(handler(target_dir, write))

    if wrap_stdio:
        resolved_launcher = list(launcher) if launcher else mcpgov_launcher()
        changes.extend(_wrap_stdio_configs(target_dir, policy_path, write, resolved_launcher))

    return changes


def tighten_policy(
    policy_path: Path,
    audit_log_path: Path,
    write: bool = False,
) -> tuple[str, dict[str, list[str]]]:
    """Shrink `allow_tools` in `mcpgov.yaml` to observed allowed tools from `.mcpgov/audit.jsonl`.

    Returns `(unified_diff, unused_tools_by_server)` where `unused_tools_by_server` maps each
    server name to `Granted - Observed`.
    """
    old_text = policy_path.read_text(encoding="utf-8")
    loaded = yaml.safe_load(old_text)
    if not isinstance(loaded, dict):
        raise ValueError(f"Policy file {policy_path} must be a YAML mapping")

    observed: dict[str, set[str]] = {}
    if audit_log_path.is_file():
        for raw_line in audit_log_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if not isinstance(rec, dict):
                continue
            if (
                rec.get("decision") == "allow"
                and rec.get("method") == "tools/call"
                and isinstance(rec.get("server"), str)
                and isinstance(rec.get("tool"), str)
                and rec["server"]
                and rec["tool"]
            ):
                observed.setdefault(rec["server"], set()).add(rec["tool"])

    updated = json.loads(json.dumps(loaded))
    servers = updated.get("servers")
    if not isinstance(servers, dict):
        servers = {}
        updated["servers"] = servers

    unused_by_server: dict[str, list[str]] = {}
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        obs_set = observed.get(srv_name, set())
        obs_sorted = sorted(obs_set)
        granted = [str(t) for t in (srv_cfg.get("allow_tools") or [])]

        if granted:
            removed = sorted(t for t in granted if t not in obs_set)
            if removed or granted != obs_sorted:
                if removed:
                    unused_by_server[srv_name] = removed
                srv_cfg["allow_tools"] = obs_sorted
                if not obs_sorted:
                    srv_cfg["default_allow_tools"] = False
        elif obs_sorted and srv_cfg.get("default_allow_tools", True):
            unused_by_server[srv_name] = ["*"]
            srv_cfg["allow_tools"] = obs_sorted

    new_text: str = yaml.safe_dump(updated, sort_keys=False, default_flow_style=False)
    diff = _make_unified_diff(policy_path.name, old_text, new_text)
    if write and diff:
        _atomic_write_text(policy_path, new_text)
    return diff, unused_by_server


def verify_audit_jsonl_detailed(
    log_path: Path,
    *,
    pubkey_path: Path | None = None,
    require_signatures: bool | None = None,
) -> dict[str, Any]:
    """Verify SHA-256 hash chain and optional Ed25519 signatures across an audit JSONL log.

    When ``require_signatures`` is ``None`` (the default), signatures are
    strictly required whenever ``pubkey_path`` is provided (fail-closed against
    signature-stripping downgrades). Pass ``require_signatures=False`` only to
    inspect legacy partially-signed logs explicitly.

    Returns a dictionary containing ``valid``, ``errors``, ``total_entries``,
    ``signed_entries``, ``verified_signatures``, and ``key_id``.
    """
    errors: list[str] = []
    report: dict[str, Any] = {
        "valid": False,
        "errors": errors,
        "total_entries": 0,
        "signed_entries": 0,
        "verified_signatures": 0,
        "key_id": None,
    }

    if not log_path.is_file():
        errors.append(f"Audit log not found: {log_path}")
        return report

    effective_require: bool = (
        (pubkey_path is not None) if require_signatures is None else bool(require_signatures)
    )

    pubkey: Any = None
    expected_key_id: str | None = None
    verify_sig_fn: Any = None
    if pubkey_path is not None:
        from mcpgov.signing import SigningError, load_public_key, verify_audit_record_signature

        try:
            pubkey, expected_key_id = load_public_key(pubkey_path)
        except (SigningError, OSError, ValueError) as exc:
            errors.append(f"Failed to load Ed25519 public key {pubkey_path}: {exc}")
            return report
        verify_sig_fn = verify_audit_record_signature
        report["key_id"] = expected_key_id
    elif effective_require:
        errors.append(
            "Ed25519 signature verification required (require_signatures=True), "
            "but no pubkey_path was provided"
        )
        return report

    raw_text = log_path.read_text(encoding="utf-8")
    if not raw_text:
        report["valid"] = True
        return report

    lines = raw_text.splitlines()
    expected_prev = _GENESIS_SHA256
    expected_seq = 1
    total_entries = 0
    signed_entries = 0
    verified_signatures = 0

    for line_no, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            errors.append(f"Line {line_no}: unexpected blank line")
            continue
        try:
            record = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {line_no}: invalid JSON ({exc})")
            continue
        if not isinstance(record, dict):
            errors.append(f"Line {line_no}: expected JSON object")
            continue

        total_entries += 1
        entry_sha = record.get("entry_sha256")
        prev_sha = record.get("prev_sha256")
        if not isinstance(entry_sha, str) or not isinstance(prev_sha, str):
            errors.append(f"Line {line_no}: missing entry_sha256 or prev_sha256")
            continue

        if prev_sha != expected_prev:
            errors.append(
                f"Line {line_no}: chain break "
                f"(prev_sha256={prev_sha[:12]} != expected {expected_prev[:12]})"
            )

        seq = record.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            errors.append(
                f"Line {line_no}: sequence break (seq={seq!r} != expected {expected_seq})"
            )
            if isinstance(seq, int) and not isinstance(seq, bool):
                expected_seq = seq + 1
        else:
            expected_seq += 1

        payload = {k: v for k, v in record.items() if k not in {"entry_sha256", "ed25519_sig"}}
        canonical = unicodedata.normalize(
            "NFC",
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        )
        recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if recomputed != entry_sha:
            errors.append(
                f"Line {line_no}: entry_sha256 mismatch "
                f"(recorded {entry_sha[:12]} != recomputed {recomputed[:12]})"
            )

        has_sig = "ed25519_sig" in record and record.get("ed25519_sig") is not None
        if has_sig:
            signed_entries += 1

        if pubkey is not None and verify_sig_fn is not None:
            if has_sig:
                sig_ok, sig_err = verify_sig_fn(record, pubkey, expected_key_id=expected_key_id)
                if sig_ok:
                    verified_signatures += 1
                else:
                    errors.append(f"Line {line_no}: Ed25519 signature invalid ({sig_err})")
            elif effective_require:
                errors.append(f"Line {line_no}: missing ed25519_sig while verifying with --pubkey")
            elif record.get("key_id") is not None:
                errors.append(f"Line {line_no}: record declares key_id but is missing ed25519_sig")

        expected_prev = entry_sha

    report["total_entries"] = total_entries
    report["signed_entries"] = signed_entries
    report["verified_signatures"] = verified_signatures
    if (
        pubkey_path is not None
        and effective_require
        and total_entries > 0
        and signed_entries < total_entries
        and not errors
    ):
        errors.append("missing ed25519_sig while verifying with --pubkey")
    report["valid"] = len(errors) == 0
    return report


def verify_audit_jsonl(
    log_path: Path,
    *,
    pubkey_path: Path | None = None,
    require_signatures: bool | None = None,
) -> tuple[bool, list[str]]:
    """Verify the SHA-256 hash chain (and optional Ed25519 signatures) of an audit JSONL log."""
    report = verify_audit_jsonl_detailed(
        log_path,
        pubkey_path=pubkey_path,
        require_signatures=require_signatures,
    )
    return bool(report["valid"]), list(report["errors"])


__all__ = [
    "DOTENV_TEMPLATE_NAMES",
    "SECRET_DOTENV_NAMES",
    "HardenChange",
    "PolicyConfig",
    "PolicyDefaults",
    "ServerPolicy",
    "SigningPolicy",
    "TaintPolicy",
    "describe_server_posture",
    "harden_workspace",
    "init_policy",
    "load_policy",
    "load_policy_dict",
    "mcpgov_launcher",
    "mcpgov_on_user_path",
    "plan_client_rule_additions",
    "tighten_policy",
    "verify_audit_jsonl",
    "verify_audit_jsonl_detailed",
]
