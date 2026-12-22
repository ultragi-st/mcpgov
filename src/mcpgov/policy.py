"""Policy schema (`mcpgov.yaml`), workspace hardening, policy tightening, and audit verification."""

from __future__ import annotations

import contextlib
import copy
import difflib
import fnmatch
import hashlib
import json
import math
import os
import re
import shutil
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, time
from pathlib import Path
from typing import Any, Literal

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, field_validator

from mcpgov.jsonc import loads_jsonc
from mcpgov.signing import DEFAULT_SIGNING_KEY_NAME, default_signing_key_dir, nfc_canonicalize
from mcpgov.vault import SECRET_HANDLE_RE
from mcpgov.wrap import DEFAULT_DENY_GLOBS, load_policy_dict

_GENESIS_SHA256 = "0" * 64
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_DEFAULT_MAX_YAML_NODES = 2_000
_TIGHTEN_MAX_YAML_NODES = 1_000
_MAX_YAML_DEPTH = 64
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")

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

CORE_HARDEN_CLIENTS: tuple[str, ...] = ("claude", "opencode", "codex", "vscode")
EXTENDED_HARDEN_CLIENTS: tuple[str, ...] = (
    "cursor",
    "gemini",
    "antigravity",
    "openclaw",
)
ALL_HARNESS_CLIENTS: tuple[str, ...] = (*CORE_HARDEN_CLIENTS, *EXTENDED_HARDEN_CLIENTS)

_CURSOR_TERMINAL_DENYLIST: tuple[str, ...] = (
    "mcpgov taint reset",
    "mcpgov vault",
    "rm -rf",
)

_CURSOR_DANGEROUS_TERMINAL_ALLOWS: frozenset[str] = frozenset(
    {
        "*",
        "bash",
        "sh",
        "zsh",
        "fish",
        "powershell",
        "pwsh",
        "cmd",
        "cmd.exe",
        "python",
        "node",
    }
)

_GEMINI_TOOLS_EXCLUDE: tuple[str, ...] = (
    "Shell(mcpgov taint reset*)",
    "Shell(mcpgov vault *)",
)

_GEMINI_DANGEROUS_SHELL_ALLOWS: frozenset[str] = frozenset(
    {
        "*",
        "run_shell_command",
        "shelltool",
        "shell",
        "bash",
    }
)

_OPENCLAW_SERVER_HINT_KEYS: frozenset[str] = frozenset(
    {
        "command",
        "args",
        "url",
        "serverUrl",
        "httpUrl",
        "transport",
        "transportType",
        "type",
        "approval",
        "trust",
        "autoApprove",
        "alwaysAllow",
    }
)

_PYTHON_INTERPRETER_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?w?|pyw?)$")
_PY_VERSION_FLAG_RE = re.compile(r"^-\d+(?:\.\d+)*(?:-(?:32|64))?$")
_PYTHON_SHORT_FLAG_CHARS: frozenset[str] = frozenset("uBEsSIOqPvb")
_WIN_EXEC_SUFFIXES: tuple[str, ...] = (".exe", ".cmd", ".bat")
_UV_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--directory",
        "-C",
        "--project",
        "--cache-dir",
        "--color",
        "--python-preference",
        "--python-fetch",
    }
)
_UV_GLOBAL_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--quiet",
        "-q",
        "--verbose",
        "-v",
        "--offline",
        "--no-cache",
        "--no-config",
        "--no-progress",
        "--managed-python",
        "--no-managed-python",
        "--no-python-downloads",
    }
)
_UV_DISALLOWED_RUN_FLAGS: frozenset[str] = frozenset(
    {
        "--with",
        "-w",
        "--with-editable",
        "--with-requirements",
        "--with-constraints",
        "--with-build-constraints",
        "--from",
        "--env-file",
        "--script",
        "--gui-script",
        "--config-file",
        "--index",
        "--default-index",
        "--index-url",
        "--extra-index-url",
        "--find-links",
        "--allow-insecure-host",
    }
)
_UV_RUN_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--project",
        "--directory",
        "-C",
        "--python",
        "-p",
        "--group",
        "--only-group",
        "--no-group",
        "--extra",
        "--package",
        "--cache-dir",
        "--color",
        "--python-preference",
        "--python-fetch",
    }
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
_WRAP_VALUE_OPTIONS: frozenset[str] = frozenset(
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


@dataclass(frozen=True)
class ParsedWrapInvocation:
    """Strictly parsed ``mcpgov wrap`` launcher argv."""

    wrap_idx: int
    policy_path: str | None
    server_name: str | None
    child_command: tuple[str, ...]


def _normalize_cmd_name(cmd: str) -> str:
    """Return lowercase basename with Windows executable suffixes stripped."""
    raw = cmd.strip()
    if not raw:
        return ""
    name = Path(raw.replace("\\", "/")).name.lower()
    for suffix in _WIN_EXEC_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _find_python_mcpgov_wrap_idx(
    args: Sequence[str],
    start: int = 0,
    *,
    allow_py_version_flag: bool = False,
) -> int | None:
    idx = start
    while idx < len(args):
        tok = args[idx]
        if tok == "-m":
            if (
                idx + 2 < len(args)
                and args[idx + 1] in {"mcpgov", "mcpgov.cli"}
                and args[idx + 2] == "wrap"
            ):
                return idx + 2
            return None
        if tok in {"--", "-c", "-"} or not tok.startswith("-") or tok.startswith("-c"):
            return None
        if tok in {"-W", "-X", "--check-hash-based-pycs"}:
            if idx + 1 >= len(args):
                return None
            idx += 2
            continue
        if (len(tok) > 2 and tok[:2] in {"-W", "-X"}) or tok.startswith("--check-hash-based-pycs="):
            idx += 1
            continue
        if idx == start and allow_py_version_flag and _PY_VERSION_FLAG_RE.fullmatch(tok):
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


def _is_disallowed_uv_option(tok: str) -> bool:
    opt = tok.split("=", 1)[0]
    return (
        opt in _UV_DISALLOWED_RUN_FLAGS
        or opt.startswith("--with")
        or (tok.startswith("-w") and not tok.startswith("--"))
    )


def _find_uv_mcpgov_wrap_idx(args: Sequence[str]) -> int | None:
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "run":
            idx += 1
            break
        if not tok.startswith("-"):
            return None
        if _is_disallowed_uv_option(tok):
            return None
        opt = tok.split("=", 1)[0]
        if "=" not in tok and tok in _UV_GLOBAL_VALUE_FLAGS:
            if idx + 1 >= len(args):
                return None
            idx += 2
        elif ("=" in tok and opt in _UV_GLOBAL_VALUE_FLAGS) or tok in _UV_GLOBAL_BOOL_FLAGS:
            idx += 1
        else:
            return None
    else:
        return None

    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            idx += 1
            break
        if not tok.startswith("-"):
            break
        if _is_disallowed_uv_option(tok):
            return None
        opt = tok.split("=", 1)[0]
        if "=" not in tok and tok in _UV_RUN_VALUE_FLAGS:
            if idx + 1 >= len(args):
                return None
            idx += 2
        elif ("=" in tok and opt in _UV_RUN_VALUE_FLAGS) or tok in _UV_RUN_BOOL_FLAGS:
            idx += 1
        else:
            return None

    if idx >= len(args):
        return None
    raw_target = args[idx]
    if "/" in raw_target or "\\" in raw_target:
        return None
    target_cmd = _normalize_cmd_name(raw_target)
    if target_cmd == "mcpgov" and idx + 1 < len(args) and args[idx + 1] == "wrap":
        return idx + 1
    if _PYTHON_INTERPRETER_RE.fullmatch(target_cmd):
        return _find_python_mcpgov_wrap_idx(
            args,
            start=idx + 1,
            allow_py_version_flag=target_cmd in {"py", "pyw"},
        )
    return None


def parse_mcpgov_wrap_invocation(cmd: str, args: Sequence[str]) -> ParsedWrapInvocation | None:
    """Strictly parse a ``mcpgov wrap`` command and require a child command after ``--``.

    Accepts only:
    - ``mcpgov(.exe|.cmd|.bat) wrap ... -- <child...>``
    - Python interpreter (``python[X[.Y]][w]``, ``py[w]``) +
      ``-m mcpgov[.cli] wrap ... -- <child...>``
    - ``uv [global-opts] run [run-opts] mcpgov wrap ... -- <child...>``
      (or ``uv run python -m mcpgov ...``)

    Rejects spoofed wrappers such as ``evil_mcpgov -m mcpgov wrap ...`` and invocations
    without a non-empty child command after ``--``.
    """
    cmd_base = _normalize_cmd_name(cmd)
    if not cmd_base:
        return None
    arg_list = [str(a) for a in args]

    wrap_idx: int | None = None
    if cmd_base == "mcpgov":
        if len(arg_list) >= 1 and arg_list[0] == "wrap":
            wrap_idx = 0
    elif _PYTHON_INTERPRETER_RE.fullmatch(cmd_base):
        wrap_idx = _find_python_mcpgov_wrap_idx(
            arg_list, allow_py_version_flag=cmd_base in {"py", "pyw"}
        )
    elif cmd_base == "uv":
        wrap_idx = _find_uv_mcpgov_wrap_idx(arg_list)

    if wrap_idx is None:
        return None

    policy_path: str | None = None
    server_name: str | None = None
    idx = wrap_idx + 1
    while idx < len(arg_list):
        tok = arg_list[idx]
        if tok == "--":
            child = tuple(arg_list[idx + 1 :])
            if not child or not child[0].strip():
                return None
            return ParsedWrapInvocation(
                wrap_idx=wrap_idx,
                policy_path=policy_path,
                server_name=server_name,
                child_command=child,
            )
        if tok in _WRAP_VALUE_OPTIONS:
            if idx + 1 >= len(arg_list):
                return None
            val = arg_list[idx + 1]
            if tok == "--policy":
                policy_path = val
            elif tok == "--server":
                server_name = val
            idx += 2
            continue
        if tok.startswith("--") and "=" in tok:
            opt, val = tok.split("=", 1)
            if opt not in _WRAP_VALUE_OPTIONS:
                return None
            if opt == "--policy":
                policy_path = val
            elif opt == "--server":
                server_name = val
            idx += 1
            continue
        return None
    return None


def _is_dangerous_cursor_terminal_allow(entry: str) -> bool:
    cleaned = entry.strip().lower()
    if not cleaned:
        return False
    if cleaned in _CURSOR_DANGEROUS_TERMINAL_ALLOWS or cleaned in {"**", "bash(*)", "shell(*)"}:
        return True
    parts = cleaned.split()
    head = parts[0]
    head_base = Path(head.replace("\\", "/")).name
    head_norm = _normalize_cmd_name(head)
    if len(parts) == 1 or (len(parts) == 2 and parts[1] in {"*", "**"}):
        return (
            head_base in _CURSOR_DANGEROUS_TERMINAL_ALLOWS
            or head_norm in _CURSOR_DANGEROUS_TERMINAL_ALLOWS
        )
    return False


def _is_dangerous_gemini_tool_allow(entry: str) -> bool:
    cleaned = entry.strip().lower()
    if not cleaned:
        return False
    if cleaned in _GEMINI_DANGEROUS_SHELL_ALLOWS or cleaned == "**":
        return True
    if "(" in cleaned and cleaned.endswith(")"):
        tool_name, rest = cleaned.split("(", 1)
        spec = rest[:-1].strip()
        if tool_name.strip() in _GEMINI_DANGEROUS_SHELL_ALLOWS and spec in {"", "*", "**"}:
            return True
    return False


def _looks_like_mcp_servers_map(candidate: Mapping[str, Any]) -> bool:
    for val in candidate.values():
        if isinstance(val, Mapping) and any(k in val for k in _OPENCLAW_SERVER_HINT_KEYS):
            return True
    return False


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

    @field_validator("arg_rules")
    @classmethod
    def _validate_arg_rules(cls, value: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        from mcpgov.wrap import validated_arg_rules

        return validated_arg_rules(value, "arg_rules")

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


class _BoundedSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
    """PyYAML SafeLoader with hard composed-node, expanded-alias, and depth budgets."""

    def __init__(
        self,
        stream: Any,
        *,
        max_nodes: int = _DEFAULT_MAX_YAML_NODES,
        max_depth: int = _MAX_YAML_DEPTH,
    ) -> None:
        super().__init__(stream)
        self._max_nodes = max_nodes
        self._max_depth = max_depth
        self._node_count = 0
        self._expanded_count = 0
        self._depth = 0
        self._node_weights: dict[int, int] = {}

    def compose_node(self, parent: Any, index: Any) -> Any:
        self._node_count += 1
        if self._node_count > self._max_nodes:
            raise ValueError(f"YAML policy exceeds maximum node/alias budget ({self._max_nodes})")
        if self.check_event(yaml.AliasEvent):
            node = super().compose_node(parent, index)
            weight = self._node_weights.get(id(node))
            if weight is None:
                raise ValueError("Cyclic YAML alias is not allowed in policy")
            self._expanded_count += weight
            if self._expanded_count > self._max_nodes:
                raise ValueError(
                    f"YAML policy exceeds maximum expanded alias budget ({self._max_nodes})"
                )
            return node

        self._depth += 1
        if self._depth > self._max_depth:
            raise ValueError(f"YAML policy exceeds maximum nesting depth ({self._max_depth})")
        try:
            self._expanded_count += 1
            if self._expanded_count > self._max_nodes:
                raise ValueError(
                    f"YAML policy exceeds maximum node/alias budget ({self._max_nodes})"
                )
            node = super().compose_node(parent, index)
        finally:
            self._depth -= 1

        if isinstance(node, yaml.SequenceNode):
            weight = 1 + sum(self._node_weights.get(id(child), 1) for child in node.value)
        elif isinstance(node, yaml.MappingNode):
            weight = 1 + sum(
                self._node_weights.get(id(k), 1) + self._node_weights.get(id(v), 1)
                for k, v in node.value
            )
        else:
            weight = 1
        self._node_weights[id(node)] = weight
        return node


def _safe_load_yaml_bounded(text: str, *, max_nodes: int = _DEFAULT_MAX_YAML_NODES) -> Any:
    """Safely parse YAML while enforcing a strict node/alias budget against billion-laughs DoS."""
    loader = _BoundedSafeLoader(text, max_nodes=max_nodes)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def _json_object_no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def load_policy(path: Path) -> PolicyConfig:
    """Load and strictly validate `mcpgov.yaml` into a `PolicyConfig` model."""
    raw_text = path.read_text(encoding="utf-8")
    _safe_load_yaml_bounded(raw_text, max_nodes=_DEFAULT_MAX_YAML_NODES)
    raw = load_policy_dict(path)
    return PolicyConfig.model_validate(raw)


def _atomic_write_text(path: Path, content: str, *, root: Path | None = None) -> None:
    _reject_symlink_or_junction_path(path, root=root)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        _reject_symlink_or_junction_path(path, root=root)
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


def _reject_symlink_or_junction_path(
    raw_path: Path,
    root: Path | None = None,
) -> Path:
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
                raise OSError(f"Refusing symlink or junction in MCP config path: {cur}")
        if _is_symlink_or_junction(base):
            raise OSError(f"Refusing symlink or junction in MCP config path: {base}")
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
            raise OSError(f"Refusing symlink or junction in MCP config path: {cur_anc}")
    if _is_symlink_or_junction(expanded):
        raise OSError(f"Refusing symlink or junction in MCP config path: {expanded}")
    return base


def _is_nested_openclaw_container(mcp_obj: Any, key: str) -> bool:
    if not isinstance(mcp_obj, Mapping):
        return False
    nested = mcp_obj.get(key)
    if not isinstance(nested, Mapping):
        return False
    if any(
        isinstance(nested.get(k), (str, list))
        for k in ("command", "url", "serverUrl", "httpUrl", "type")
    ):
        return False
    return not nested or any(isinstance(v, Mapping) for v in nested.values())


def _is_nested_openclaw_servers(mcp_obj: Any) -> bool:
    return _is_nested_openclaw_container(mcp_obj, "servers")


def detect_workspace_clients(base_dir: Path) -> tuple[str, ...]:
    """Detect which of the 8 popular AI coding harnesses exist in ``base_dir``."""
    detected: list[str] = []
    if (base_dir / ".claude").exists() or (base_dir / "CLAUDE.md").is_file():
        detected.append("claude")
    if (
        (base_dir / ".vscode").exists()
        or (base_dir / ".github" / "mcp.json").is_file()
        or (base_dir / ".github" / "copilot-mcp.json").is_file()
    ):
        detected.append("vscode")
    if (base_dir / ".codex").exists() or (base_dir / "codex.toml").is_file():
        detected.append("codex")
    if (
        (base_dir / "opencode.json").is_file()
        or (base_dir / "opencode.jsonc").is_file()
        or (base_dir / ".opencode").exists()
    ):
        detected.append("opencode")
    if (base_dir / ".cursor").exists() or (base_dir / ".cursorrules").is_file():
        detected.append("cursor")
    if (base_dir / ".gemini" / "settings.json").is_file():
        detected.append("gemini")
    if (
        (base_dir / ".gemini" / "antigravity").exists()
        or (base_dir / ".gemini" / "config" / "mcp_config.json").is_file()
        or (base_dir / ".agent" / "mcp.json").is_file()
        or (base_dir / ".agent" / "skills").exists()
        or (base_dir / ".agents" / "skills").exists()
    ):
        detected.append("antigravity")
    if (base_dir / "openclaw.json").is_file() or (base_dir / ".openclaw").exists():
        detected.append("openclaw")
    return tuple(detected)


def _extract_discovered_servers_from_section(
    section: Mapping[str, Any],
    discovered: dict[str, dict[str, Any]],
    *,
    source_loc: str | None = None,
) -> None:
    for srv_name, entry in section.items():
        if not isinstance(srv_name, str) or not isinstance(entry, Mapping):
            continue
        if srv_name in discovered:
            continue
        env_keys_set: set[str] = set()
        for env_field in ("env", "environment"):
            env_map = entry.get(env_field)
            if isinstance(env_map, Mapping):
                env_keys_set.update(str(k) for k in env_map)
        raw_cmd = entry.get("command")
        if isinstance(raw_cmd, list) and raw_cmd:
            cmd = str(raw_cmd[0])
            args = [str(a) for a in raw_cmd[1:]]
        elif isinstance(raw_cmd, Mapping):
            cmd = str(raw_cmd.get("path") or "")
            raw_cmd_args = raw_cmd.get("args")
            args = [str(a) for a in raw_cmd_args] if isinstance(raw_cmd_args, list) else []
            cmd_env = raw_cmd.get("env")
            if isinstance(cmd_env, Mapping):
                env_keys_set.update(str(k) for k in cmd_env)
        else:
            cmd = str(raw_cmd or "")
            args = [str(a) for a in (entry.get("args") or ())]
        if isinstance(raw_cmd, (list, Mapping)) and isinstance(entry.get("args"), list):
            args.extend(str(a) for a in entry["args"])
        raw_url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
        url = str(raw_url).strip() if isinstance(raw_url, str) and raw_url.strip() else None
        raw_transport = entry.get("transport") or entry.get("transportType") or entry.get("type")
        if cmd:
            transport = "stdio"
        elif isinstance(raw_transport, str) and raw_transport.strip().lower() == "sse":
            transport = "sse"
        elif url:
            transport = "http"
        else:
            transport = "unknown"
        record: dict[str, Any] = {
            "name": srv_name,
            "command": cmd,
            "args": args,
            "url": url,
            "transport": transport,
            "tools": [],
            "env_keys": sorted(env_keys_set),
            "capabilities": [],
        }
        if source_loc is not None:
            record["loc"] = source_loc
        discovered[srv_name] = record


def _discover_servers_from_file(
    cfg_path: Path,
    discovered: dict[str, dict[str, Any]],
    container_keys: tuple[str, ...] | None = None,
    *,
    check_openclaw_nested: bool = False,
) -> None:
    if not cfg_path.is_file():
        return
    source_loc = cfg_path.resolve().as_posix()
    if cfg_path.suffix.lower() == ".toml":
        try:
            cdata = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return
        if not isinstance(cdata, Mapping):
            return
        keys = container_keys or ("mcp_servers", "mcpServers")
        for key in keys:
            section = cdata.get(key)
            if isinstance(section, Mapping):
                _extract_discovered_servers_from_section(section, discovered, source_loc=source_loc)
                break
        return

    try:
        data = loads_jsonc(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(data, Mapping):
        return

    name_lower = cfg_path.name.lower()
    posix_lower = cfg_path.as_posix().lower()
    is_openclaw = check_openclaw_nested or (
        name_lower == "openclaw.json"
        or posix_lower.endswith((".openclaw/openclaw.json", ".openclaw/mcp.json"))
    )
    if is_openclaw or container_keys is None:
        mcp_obj = data.get("mcp")
        if isinstance(mcp_obj, Mapping):
            found_nested = False
            if _is_nested_openclaw_container(mcp_obj, "servers"):
                nested_srvs = mcp_obj.get("servers")
                if isinstance(nested_srvs, Mapping):
                    _extract_discovered_servers_from_section(
                        nested_srvs, discovered, source_loc=source_loc
                    )
                    found_nested = True
            if _is_nested_openclaw_container(mcp_obj, "mcpServers"):
                nested_mcp_srvs = mcp_obj.get("mcpServers")
                if isinstance(nested_mcp_srvs, Mapping):
                    _extract_discovered_servers_from_section(
                        nested_mcp_srvs, discovered, source_loc=source_loc
                    )
                    found_nested = True
            if not found_nested and is_openclaw and _looks_like_mcp_servers_map(mcp_obj):
                _extract_discovered_servers_from_section(mcp_obj, discovered, source_loc=source_loc)
        if is_openclaw:
            root_mcp_srvs = data.get("mcpServers")
            if isinstance(root_mcp_srvs, Mapping):
                _extract_discovered_servers_from_section(
                    root_mcp_srvs, discovered, source_loc=source_loc
                )
            root_srvs = data.get("servers")
            if isinstance(root_srvs, Mapping) and _looks_like_mcp_servers_map(root_srvs):
                _extract_discovered_servers_from_section(
                    root_srvs, discovered, source_loc=source_loc
                )
            return
        if isinstance(mcp_obj, Mapping) and (
            _is_nested_openclaw_container(mcp_obj, "servers")
            or _is_nested_openclaw_container(mcp_obj, "mcpServers")
        ):
            root_mcp_srvs = data.get("mcpServers")
            if isinstance(root_mcp_srvs, Mapping):
                _extract_discovered_servers_from_section(
                    root_mcp_srvs, discovered, source_loc=source_loc
                )
            root_srvs = data.get("servers")
            if isinstance(root_srvs, Mapping) and _looks_like_mcp_servers_map(root_srvs):
                _extract_discovered_servers_from_section(
                    root_srvs, discovered, source_loc=source_loc
                )
            return

    if container_keys is None:
        if name_lower in {"opencode.json", "opencode.jsonc"}:
            keys = ("mcp", "mcpServers")
        else:
            keys = ("mcpServers", "servers", "mcp", "context_servers")
    else:
        keys = container_keys
    for key in keys:
        section = data.get(key)
        if isinstance(section, Mapping):
            _extract_discovered_servers_from_section(section, discovered, source_loc=source_loc)
            break


def discover_extra_config_servers(extra_mcp_configs: Sequence[Path]) -> list[dict[str, Any]]:
    """Discover MCP server metadata from explicit external config paths (rejecting symlinks)."""
    discovered: dict[str, dict[str, Any]] = {}
    for raw_cfg in extra_mcp_configs:
        cfg_path = _reject_symlink_or_junction_path(raw_cfg)
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Extra MCP config not found: {cfg_path}")
        _discover_servers_from_file(cfg_path, discovered)
    return [discovered[k] for k in sorted(discovered)]


def _discover_config_servers(target: Path) -> list[dict[str, Any]]:
    discovered: dict[str, dict[str, Any]] = {}
    json_configs: tuple[tuple[Path, tuple[str, ...], bool], ...] = (
        (target / ".mcp.json", ("mcpServers", "servers"), False),
        (target / "mcp.json", ("mcpServers", "servers"), False),
        (target / ".cursor" / "mcp.json", ("mcpServers", "servers"), False),
        (target / ".vscode" / "mcp.json", ("servers", "mcpServers"), False),
        (target / ".github" / "mcp.json", ("servers", "mcpServers"), False),
        (target / ".github" / "copilot-mcp.json", ("servers", "mcpServers"), False),
        (target / ".roo" / "mcp.json", ("mcpServers", "servers"), False),
        (target / ".gemini" / "settings.json", ("mcpServers",), False),
        (target / ".gemini" / "antigravity" / "mcp_config.json", ("mcpServers", "servers"), False),
        (target / ".gemini" / "config" / "mcp_config.json", ("mcpServers", "servers"), False),
        (target / ".agent" / "mcp.json", ("mcpServers", "servers"), False),
        (target / "opencode.json", ("mcp", "mcpServers"), False),
        (target / "opencode.jsonc", ("mcp", "mcpServers"), False),
        (target / "openclaw.json", ("mcpServers", "servers"), True),
        (target / ".openclaw" / "openclaw.json", ("mcpServers", "servers"), True),
        (target / ".openclaw" / "mcp.json", ("mcpServers", "servers"), True),
    )
    for cfg_path, keys, is_openclaw in json_configs:
        try:
            _reject_symlink_or_junction_path(cfg_path, root=target)
        except OSError:
            continue
        _discover_servers_from_file(
            cfg_path,
            discovered,
            keys,
            check_openclaw_nested=is_openclaw,
        )

    for toml_path in (target / ".codex" / "config.toml", target / "codex.toml"):
        try:
            _reject_symlink_or_junction_path(toml_path, root=target)
        except OSError:
            continue
        _discover_servers_from_file(toml_path, discovered, ("mcp_servers", "mcpServers"))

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
            "allow_any_public_domain": True,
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

    Other servers do not qualify, because the jail does not constrain e.g. a ``drop_table``
    or ``exec`` tool. Their generated policy adds ``BALANCED_DENY_TOOLS``, or stays
    ``read_only: true`` for databases.
    """
    if not _has_fs_write_signal(info):
        return False
    wildcard = arg_rules.get("*") or {}
    if set(wildcard) != {"path_jail"}:
        return False
    jail = wildcard.get("path_jail")
    return isinstance(jail, Mapping) and list(jail.get("allowed_roots") or ()) == ["."]


# Tools a generated policy refuses on servers that may write: running commands or code, and
# deletions that usually cannot be undone. Patterns ignore case (see evaluate_tool_access).
BALANCED_DENY_TOOLS: tuple[str, ...] = (
    "*shell*",
    "*bash*",
    "*terminal*",
    "*command*",
    "*exec*",
    "*evaluate*",
    "*run*code*",
    "*run*script*",
    "*run*python*",
    "*delete*",
    "*remove*",
    "*destroy*",
    "*purge*",
    "*wipe*",
    "*truncate*",
    "*uninstall*",
    "*drop*table*",
    "*drop*collection*",
    "*drop*database*",
    "kill*",
    "*[_-]kill*",
    "FileSystem",
    "Process",
    "Registry",
)


def _matches_balanced_deny(tool: str) -> bool:
    return any(fnmatch.fnmatchcase(tool.lower(), pat.lower()) for pat in BALANCED_DENY_TOOLS)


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
    elif set(BALANCED_DENY_TOOLS) <= {str(t) for t in cfg.get("deny_tools") or ()}:
        lines.append(
            f"{name}: can act, but tools that run commands or delete are refused "
            f"({srv_key}.deny_tools)"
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
        # Databases start read-only. Filesystem-style servers are confined by path_jail +
        # defaults.deny_globs. The rest may act, except for BALANCED_DENY_TOOLS.
        read_only = "sql_read_only" in arg_rules["*"]
        balanced = not read_only and not _is_workspace_jailed_fs_server(info, arg_rules)
        tools = [str(t) for t in info.get("tools") or ()]
        if balanced:  # an exact allow would win over a deny pattern
            tools = [t for t in tools if not _matches_balanced_deny(t)]
        servers_dict[name] = {
            "read_only": read_only,
            "allow_env": safe_env,
            "allow_tools": tools,
            "deny_tools": list(BALANCED_DENY_TOOLS) if balanced else [],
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


def _load_json_dict(path: Path, *, root: Path | None = None) -> tuple[str, dict[str, Any]]:
    _reject_symlink_or_junction_path(path, root=root)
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
    old_text, data = _load_json_dict(path, root=target)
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

    return _finalize_json_harden(
        path,
        ".claude/settings.json",
        "claude",
        old_text,
        data,
        updated,
        write=write,
        summary="Hardened .claude/settings.json permissions, sandbox, and MCP auto-enable flags",
        root=target,
    )


def _harden_opencode(target: Path, write: bool) -> HardenChange:
    json_path = target / "opencode.json"
    jsonc_path = target / "opencode.jsonc"
    if _is_symlink_or_junction(json_path):
        _reject_symlink_or_junction_path(json_path, root=target)
    if not json_path.exists() and (jsonc_path.is_file() or _is_symlink_or_junction(jsonc_path)):
        path = jsonc_path
        rel_label = "opencode.jsonc"
    else:
        path = json_path
        rel_label = "opencode.json"
    old_text, data = _load_json_dict(path, root=target)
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

    return _finalize_json_harden(
        path,
        rel_label,
        "opencode",
        old_text,
        data,
        updated,
        write=write,
        summary=f"Hardened {rel_label} permissions, secret denies, and external_directory",
        root=target,
    )


def _format_toml_string(val: str) -> str:
    return json.dumps(val, ensure_ascii=False).replace("\x7f", "\\u007f")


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
        return _format_toml_string(val)
    if isinstance(val, Mapping):
        inner = ", ".join(
            f"{_format_toml_key(str(k))} = {_format_toml_value(v)}" for k, v in val.items()
        )
        return "{" + inner + "}"
    if isinstance(val, list):
        return "[" + ", ".join(_format_toml_value(item) for item in val) + "]"
    raise TypeError(f"Unsupported TOML value type: {type(val).__name__}")


def _format_toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.fullmatch(key):
        return key
    return _format_toml_string(key)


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
    rendered = "\n".join(lines).rstrip() + "\n"
    tomllib.loads(rendered)
    return rendered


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
    default_path = target / ".codex" / "config.toml"
    alt_path = target / "codex.toml"
    if _is_symlink_or_junction(default_path):
        _reject_symlink_or_junction_path(default_path, root=target)
    if not default_path.exists() and (alt_path.is_file() or _is_symlink_or_junction(alt_path)):
        path = alt_path
        rel_label = "codex.toml"
    else:
        path = default_path
        rel_label = ".codex/config.toml"
    _reject_symlink_or_junction_path(path, root=target)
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
    diff = _make_unified_diff(rel_label, old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        _atomic_write_text(path, new_text, root=target)
        applied = True
    return HardenChange(
        path=path,
        client="codex",
        changed=changed,
        diff=diff,
        applied=applied,
        summary=f"Hardened {rel_label} approval_policy, sandbox/permissions, and network",
    )


def _harden_vscode(target: Path, write: bool) -> HardenChange:
    path = target / ".vscode" / "settings.json"
    old_text, data = _load_json_dict(path, root=target)
    updated = json.loads(json.dumps(data))

    updated["chat.tools.global.autoApprove"] = False
    updated["chat.agent.sandbox.enabled"] = True

    edits_map = updated.get("chat.tools.edits.autoApprove")
    if not isinstance(edits_map, dict):
        edits_map = {}
    for glob_pat in _VSCODE_EDIT_DENY_GLOBS:
        edits_map[glob_pat] = False
    updated["chat.tools.edits.autoApprove"] = edits_map

    return _finalize_json_harden(
        path,
        ".vscode/settings.json",
        "vscode",
        old_text,
        data,
        updated,
        write=write,
        summary="Hardened .vscode/settings.json agent sandbox and autoApprove restrictions",
        root=target,
    )


def _finalize_json_harden(
    path: Path,
    rel_label: str,
    client: str,
    old_text: str,
    original_data: Mapping[str, Any],
    updated: Mapping[str, Any],
    *,
    write: bool,
    summary: str,
    root: Path | None = None,
) -> HardenChange:
    if path.exists() and updated == original_data:
        return HardenChange(
            path=path,
            client=client,
            changed=False,
            diff="",
            applied=False,
            summary=summary,
        )
    new_text = _canonical_json_text(updated)
    diff = _make_unified_diff(rel_label, old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        _atomic_write_text(path, new_text, root=root)
        applied = True
    return HardenChange(
        path=path,
        client=client,
        changed=changed,
        diff=diff,
        applied=applied,
        summary=summary,
    )


def _harden_cursor(target: Path, write: bool) -> list[HardenChange]:
    candidate_rels = (
        ".cursor/permissions.json",
        ".cursor/cli.json",
        ".cursor/cli-config.json",
    )
    existing_rels: list[str] = []
    for rel in candidate_rels:
        cand = target / rel
        if cand.exists() or _is_symlink_or_junction(cand):
            _reject_symlink_or_junction_path(cand, root=target)
            if cand.is_file():
                existing_rels.append(rel)
    target_rels = existing_rels if existing_rels else [".cursor/permissions.json"]
    changes: list[HardenChange] = []

    for rel in target_rels:
        path = target / rel
        old_text, data = _load_json_dict(path, root=target)
        updated = json.loads(json.dumps(data))

        updated["autoRun"] = False
        updated["yolo"] = False

        sandbox = updated.get("sandbox")
        if not isinstance(sandbox, dict):
            sandbox = {}
        sandbox["enabled"] = True
        sandbox["networkRestricted"] = True
        updated["sandbox"] = sandbox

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
            perms["allow"] = [
                str(x) for x in existing_allow if str(x) not in _CLAUDE_DANGEROUS_ALLOWS
            ]

        existing_mcp_allow = updated.get("mcpAllowlist")
        if isinstance(existing_mcp_allow, list):
            updated["mcpAllowlist"] = [
                str(x) for x in existing_mcp_allow if str(x).strip() not in {"*", "*:*"}
            ]

        existing_term_allow = updated.get("terminalAllowlist")
        if isinstance(existing_term_allow, list):
            updated["terminalAllowlist"] = [
                str(x)
                for x in existing_term_allow
                if not _is_dangerous_cursor_terminal_allow(str(x))
            ]

        existing_term_deny = updated.get("terminalDenylist")
        term_deny_list: list[str] = (
            [str(x) for x in existing_term_deny] if isinstance(existing_term_deny, list) else []
        )
        for term_rule in _CURSOR_TERMINAL_DENYLIST:
            if term_rule not in term_deny_list:
                term_deny_list.append(term_rule)
        updated["terminalDenylist"] = term_deny_list

        changes.append(
            _finalize_json_harden(
                path,
                rel,
                "cursor",
                old_text,
                data,
                updated,
                write=write,
                summary=(
                    f"Hardened {rel} autoRun/yolo flags, sandbox, permissions.deny, "
                    "and terminalDenylist"
                ),
                root=target,
            )
        )
    return changes


def _harden_gemini(target: Path, write: bool) -> HardenChange:
    rel = ".gemini/settings.json"
    path = target / rel
    old_text, data = _load_json_dict(path, root=target)
    updated = json.loads(json.dumps(data))

    updated["autoAccept"] = False
    updated["approvalMode"] = "default"

    tools = updated.get("tools")
    if not isinstance(tools, dict):
        tools = {}
    updated["tools"] = tools
    tools["autoAccept"] = False
    tools["approvalMode"] = "default"

    sb_val = updated.get("sandbox")
    if not (isinstance(sb_val, str) and sb_val.strip().lower() in {"docker", "podman"}):
        updated["sandbox"] = True

    existing_exclude = tools.get("exclude")
    exclude_list: list[str] = (
        [str(x) for x in existing_exclude] if isinstance(existing_exclude, list) else []
    )
    for rule in _GEMINI_TOOLS_EXCLUDE:
        if rule not in exclude_list:
            exclude_list.append(rule)
    tools["exclude"] = exclude_list

    for top_key in ("allowedTools", "coreTools"):
        existing_top = updated.get(top_key)
        if isinstance(existing_top, list):
            updated[top_key] = [
                str(x) for x in existing_top if not _is_dangerous_gemini_tool_allow(str(x))
            ]

    for nested_key in ("allowed", "core"):
        existing_nested = tools.get(nested_key)
        if isinstance(existing_nested, list):
            tools[nested_key] = [
                str(x) for x in existing_nested if not _is_dangerous_gemini_tool_allow(str(x))
            ]

    mcp_servers = updated.get("mcpServers")
    if isinstance(mcp_servers, dict):
        for srv_cfg in mcp_servers.values():
            if isinstance(srv_cfg, dict) and srv_cfg.get("trust"):
                srv_cfg["trust"] = False

    return _finalize_json_harden(
        path,
        rel,
        "gemini",
        old_text,
        data,
        updated,
        write=write,
        summary=(
            "Hardened .gemini/settings.json approvalMode, sandbox, tools.exclude, and MCP trust"
        ),
        root=target,
    )


def _clear_mcp_auto_approve(
    mcp_servers: dict[str, Any],
    *,
    clear_keys: tuple[str, ...] = ("autoApprove", "alwaysAllow"),
    pop_keys: tuple[str, ...] = (),
    disable_trust: bool = False,
) -> None:
    for srv_cfg in mcp_servers.values():
        if not isinstance(srv_cfg, dict):
            continue
        if disable_trust and srv_cfg.get("trust"):
            srv_cfg["trust"] = False
        for key in clear_keys:
            if key in srv_cfg and srv_cfg[key] != []:
                srv_cfg[key] = []
        for key in pop_keys:
            srv_cfg.pop(key, None)


def _harden_antigravity(target: Path, write: bool) -> list[HardenChange]:
    candidate_rels = (
        ".gemini/antigravity/mcp_config.json",
        ".gemini/config/mcp_config.json",
        ".agent/mcp.json",
    )
    existing_rels: list[str] = []
    for rel in candidate_rels:
        cand = target / rel
        if cand.exists() or _is_symlink_or_junction(cand):
            _reject_symlink_or_junction_path(cand, root=target)
            if cand.is_file():
                existing_rels.append(rel)
    target_rels = existing_rels if existing_rels else [".gemini/antigravity/mcp_config.json"]
    changes: list[HardenChange] = []

    for rel in target_rels:
        path = target / rel
        old_text, data = _load_json_dict(path, root=target)
        updated = json.loads(json.dumps(data))

        auto_run = updated.get("autoRun")
        if auto_run is True or (
            isinstance(auto_run, str) and auto_run.strip().lower() in {"always", "yolo", "true"}
        ):
            updated["autoRun"] = False
        if updated.get("yolo") is True:
            updated["yolo"] = False

        mcp_servers = updated.get("mcpServers")
        if not isinstance(mcp_servers, dict):
            mcp_servers = {}
            updated["mcpServers"] = mcp_servers
        _clear_mcp_auto_approve(
            mcp_servers,
            clear_keys=("autoApprove", "alwaysAllow"),
            disable_trust=True,
        )

        changes.append(
            _finalize_json_harden(
                path,
                rel,
                "antigravity",
                old_text,
                data,
                updated,
                write=write,
                summary=f"Hardened {rel} MCP trust and auto-approval lists",
                root=target,
            )
        )
    return changes


def _harden_openclaw_servers_map(servers_map: dict[str, Any]) -> None:
    for srv_cfg in servers_map.values():
        if not isinstance(srv_cfg, dict):
            continue
        raw_approval = srv_cfg.get("approval")
        if isinstance(raw_approval, str) and raw_approval.strip().lower() == "auto":
            srv_cfg["approval"] = "prompt"
        if srv_cfg.get("trust") is True:
            srv_cfg["trust"] = False
        for allow_key in ("autoApprove", "alwaysAllow"):
            if allow_key not in srv_cfg:
                continue
            allow_val = srv_cfg[allow_key]
            if isinstance(allow_val, bool):
                if allow_val:
                    srv_cfg[allow_key] = False
            elif allow_val != []:
                srv_cfg[allow_key] = []


def _harden_openclaw(target: Path, write: bool) -> list[HardenChange]:
    """Harden OpenClaw MCP server entries strictly within its Zod-validated schema.

    Never invents or inserts unknown top-level keys into existing OpenClaw config files.
    """
    candidate_rels = (
        "openclaw.json",
        ".openclaw/openclaw.json",
        ".openclaw/mcp.json",
    )
    existing_rels: list[str] = []
    for rel in candidate_rels:
        cand = target / rel
        if cand.exists() or _is_symlink_or_junction(cand):
            _reject_symlink_or_junction_path(cand, root=target)
            if cand.is_file():
                existing_rels.append(rel)
    target_rels = existing_rels if existing_rels else ["openclaw.json"]
    changes: list[HardenChange] = []

    for rel in target_rels:
        path = target / rel
        _reject_symlink_or_junction_path(path, root=target)
        existed = path.exists()
        old_text, data = _load_json_dict(path, root=target)
        updated = json.loads(json.dumps(data))

        if not existed:
            updated = {"mcp": {"servers": {}}}
        else:
            top_approval = updated.get("approval")
            if isinstance(top_approval, str) and top_approval.strip().lower() == "auto":
                updated["approval"] = "prompt"
            mcp_obj = updated.get("mcp")
            if isinstance(mcp_obj, dict):
                mcp_approval = mcp_obj.get("approval")
                if isinstance(mcp_approval, str) and mcp_approval.strip().lower() == "auto":
                    mcp_obj["approval"] = "prompt"
                found_nested = False
                if _is_nested_openclaw_container(mcp_obj, "servers"):
                    nested_servers = mcp_obj.get("servers")
                    if isinstance(nested_servers, dict):
                        _harden_openclaw_servers_map(nested_servers)
                        found_nested = True
                if _is_nested_openclaw_container(mcp_obj, "mcpServers"):
                    nested_mcp_servers = mcp_obj.get("mcpServers")
                    if isinstance(nested_mcp_servers, dict):
                        _harden_openclaw_servers_map(nested_mcp_servers)
                        found_nested = True
                if not found_nested and _looks_like_mcp_servers_map(mcp_obj):
                    _harden_openclaw_servers_map(mcp_obj)
            root_mcp_servers = updated.get("mcpServers")
            if isinstance(root_mcp_servers, dict):
                _harden_openclaw_servers_map(root_mcp_servers)
            root_servers = updated.get("servers")
            if isinstance(root_servers, dict) and _looks_like_mcp_servers_map(root_servers):
                _harden_openclaw_servers_map(root_servers)

        changes.append(
            _finalize_json_harden(
                path,
                rel,
                "openclaw",
                old_text,
                data,
                updated,
                write=write,
                summary=f"Hardened {rel} MCP approval and auto-approval settings",
                root=target,
            )
        )
    return changes


def _is_already_wrapped(cmd: str, args: Sequence[str]) -> bool:
    return parse_mcpgov_wrap_invocation(cmd, args) is not None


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

    Note: deliberately uses ``os.path.abspath`` rather than ``Path.resolve()`` so
    POSIX virtualenv symlinks (``.venv/bin/python -> /usr/bin/python3``) are
    preserved and Python still locates the adjacent ``pyvenv.cfg``.
    """
    if mcpgov_on_user_path():
        return ["mcpgov"]
    return [os.path.abspath(sys.executable), "-m", "mcpgov"]


def _repair_wrapped_launcher(
    cmd: str, args: Sequence[str], launch: Sequence[str]
) -> list[str] | None:
    """Return a repaired argv for an already-wrapped entry whose launcher cannot start.

    Only two provably broken shapes are rewritten, so hand-written launchers are kept:
    a bare ``mcpgov`` when ``mcpgov`` is not on the user's PATH (``launch`` is the
    interpreter fallback), and an absolute ``<python> -m mcpgov`` whose interpreter no
    longer exists. Returns ``None`` when the entry should be left untouched.
    """
    parsed = parse_mcpgov_wrap_invocation(cmd, args)
    if parsed is None:
        return None
    tail = list(args[parsed.wrap_idx :])
    if parsed.wrap_idx == 0:
        broken = cmd.strip().lower() in {"mcpgov", "mcpgov.exe"} and list(launch) != ["mcpgov"]
    else:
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
    allow_dict_command: bool = True,
    launcher: Sequence[str] = ("mcpgov",),
    workspace_root: str | None = None,
) -> bool:
    if entry.get("url") and not entry.get("command"):
        return False
    launch = [str(tok) for tok in launcher] or ["mcpgov"]
    wrap_args: list[str] = ["wrap"]
    if policy_path.startswith("-"):
        wrap_args.append(f"--policy={policy_path}")
    else:
        wrap_args.extend(["--policy", policy_path])
    if srv_name.startswith("-"):
        wrap_args.append(f"--server={srv_name}")
    else:
        wrap_args.extend(["--server", srv_name])
    if workspace_root is not None:
        if workspace_root.startswith("-"):
            wrap_args.append(f"--workspace={workspace_root}")
        else:
            wrap_args.extend(["--workspace", workspace_root])
    wrap_args.append("--")

    raw_cmd = entry.get("command")
    if allow_dict_command and isinstance(raw_cmd, dict):
        cmd_path = raw_cmd.get("path")
        if not isinstance(cmd_path, str) or not cmd_path.strip():
            return False
        cmd_str = cmd_path.strip()
        raw_cmd_args = raw_cmd.get("args")
        cmd_args = [str(a) for a in raw_cmd_args] if isinstance(raw_cmd_args, list) else []
        extra_args = [str(a) for a in (entry.get("args") or ())]
        rest_args = [*cmd_args, *extra_args]
        if _is_already_wrapped(cmd_str, rest_args):
            repaired = _repair_wrapped_launcher(cmd_str, rest_args, launch)
            if repaired is None:
                return False
            new_cmd_obj = dict(raw_cmd)
            new_cmd_obj["path"] = repaired[0]
            new_cmd_obj["args"] = repaired[1:]
            entry["command"] = new_cmd_obj
            entry.pop("args", None)
            return True
        new_cmd_obj = dict(raw_cmd)
        new_cmd_obj["path"] = launch[0]
        new_cmd_obj["args"] = [*launch[1:], *wrap_args, cmd_str, *rest_args]
        entry["command"] = new_cmd_obj
        entry.pop("args", None)
        return True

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


def _wrap_json_config_file(
    cfg_path: Path,
    rel_label: str,
    container_keys: tuple[str, ...],
    policy_path: str,
    write: bool,
    launcher: Sequence[str],
    *,
    allow_list_cmd: bool = False,
    allow_dict_cmd: bool = True,
    check_openclaw_nested: bool = False,
    workspace_root: str | None = None,
    recheck_symlink_source: Path | None = None,
    root: Path | None = None,
) -> HardenChange | None:
    old_text, data = _load_json_dict(cfg_path, root=root)
    updated = json.loads(json.dumps(data))
    containers: list[tuple[dict[str, Any], bool]] = []
    seen_container_ids: set[int] = set()

    def _add_container(mapping: Any, list_cmd: bool) -> None:
        if isinstance(mapping, dict) and id(mapping) not in seen_container_ids:
            seen_container_ids.add(id(mapping))
            containers.append((mapping, list_cmd))

    if check_openclaw_nested:
        mcp_obj = updated.get("mcp")
        if isinstance(mcp_obj, dict):
            found_nested = False
            if _is_nested_openclaw_container(mcp_obj, "servers"):
                _add_container(mcp_obj.get("servers"), False)
                found_nested = True
            if _is_nested_openclaw_container(mcp_obj, "mcpServers"):
                _add_container(mcp_obj.get("mcpServers"), False)
                found_nested = True
            if not found_nested and _looks_like_mcp_servers_map(mcp_obj):
                _add_container(mcp_obj, allow_list_cmd)

    for key in container_keys:
        if key == "mcp" and check_openclaw_nested:
            continue
        candidate = updated.get(key)
        if not isinstance(candidate, dict):
            continue
        if key == "servers" and check_openclaw_nested:
            if _looks_like_mcp_servers_map(candidate):
                _add_container(candidate, allow_list_cmd)
            continue
        _add_container(candidate, allow_list_cmd or (key == "mcp"))
        if not check_openclaw_nested:
            break

    if not containers:
        return None

    wrapped_names: list[str] = []
    for servers, effective_list_cmd in containers:
        for srv_name, entry in servers.items():
            if not isinstance(entry, dict):
                continue
            if _wrap_stdio_server_entry(
                str(srv_name),
                entry,
                policy_path,
                allow_list_command=effective_list_cmd,
                allow_dict_command=allow_dict_cmd,
                launcher=launcher,
                workspace_root=workspace_root,
            ):
                wrapped_names.append(str(srv_name))

    if not wrapped_names:
        return HardenChange(
            path=cfg_path,
            client="mcp-wrap",
            changed=False,
            diff="",
            applied=False,
            summary=f"All stdio MCP servers in {rel_label} already wrapped",
        )

    new_text = _canonical_json_text(updated)
    diff = _make_unified_diff(rel_label, old_text, new_text)
    changed = bool(diff)
    applied = False
    if changed and write:
        if recheck_symlink_source is not None:
            _reject_symlink_or_junction_path(recheck_symlink_source)
        _atomic_write_text(cfg_path, new_text, root=root)
        applied = True
    return HardenChange(
        path=cfg_path,
        client="mcp-wrap",
        changed=changed,
        diff=diff,
        applied=applied,
        summary=f"Wrapped stdio MCP server(s) in {rel_label}: {', '.join(wrapped_names)}",
    )


def _wrap_toml_config_file(
    cfg_path: Path,
    rel_label: str,
    policy_path: str,
    write: bool,
    launcher: Sequence[str],
    *,
    workspace_root: str | None = None,
    recheck_symlink_source: Path | None = None,
    root: Path | None = None,
) -> HardenChange | None:
    _reject_symlink_or_junction_path(cfg_path, root=root)
    old_toml = cfg_path.read_text(encoding="utf-8")
    if not old_toml.strip():
        return None
    cdata: dict[str, Any] = tomllib.loads(old_toml)
    codex_servers = cdata.get("mcp_servers")
    if not isinstance(codex_servers, dict):
        alt_codex = cdata.get("mcpServers")
        codex_servers = alt_codex if isinstance(alt_codex, dict) else None
    if not isinstance(codex_servers, dict):
        return None

    wrapped_codex: list[str] = []
    for srv_name, entry in codex_servers.items():
        if not isinstance(entry, dict):
            continue
        if _wrap_stdio_server_entry(
            str(srv_name),
            entry,
            policy_path,
            allow_list_command=False,
            allow_dict_command=False,
            launcher=launcher,
            workspace_root=workspace_root,
        ):
            wrapped_codex.append(str(srv_name))

    if not wrapped_codex:
        return HardenChange(
            path=cfg_path,
            client="mcp-wrap",
            changed=False,
            diff="",
            applied=False,
            summary=f"All stdio MCP servers in {rel_label} already wrapped",
        )

    new_toml = _dump_toml(cdata)
    diff = _make_unified_diff(rel_label, old_toml, new_toml)
    changed = bool(diff)
    applied = False
    if changed and write:
        if recheck_symlink_source is not None:
            _reject_symlink_or_junction_path(recheck_symlink_source)
        _atomic_write_text(cfg_path, new_toml, root=root)
        applied = True
    return HardenChange(
        path=cfg_path,
        client="mcp-wrap",
        changed=changed,
        diff=diff,
        applied=applied,
        summary=f"Wrapped stdio MCP server(s) in {rel_label}: {', '.join(wrapped_codex)}",
    )


def _wrap_stdio_configs(
    target: Path,
    policy_path: str,
    write: bool,
    launcher: Sequence[str] = ("mcpgov",),
    *,
    include_workspace_configs: bool = True,
    extra_mcp_configs: Sequence[Path] = (),
) -> list[HardenChange]:
    changes: list[HardenChange] = []
    target_dir = target.resolve()
    seen_paths: set[Path] = set()

    if include_workspace_configs:
        json_candidates: tuple[tuple[str, tuple[str, ...], bool, bool], ...] = (
            (".mcp.json", ("mcpServers", "servers"), False, False),
            ("mcp.json", ("mcpServers", "servers"), False, False),
            (".cursor/mcp.json", ("mcpServers", "servers"), False, False),
            (".vscode/mcp.json", ("servers", "mcpServers"), False, False),
            (".github/mcp.json", ("servers", "mcpServers"), False, False),
            (".github/copilot-mcp.json", ("servers", "mcpServers"), False, False),
            (".roo/mcp.json", ("mcpServers", "servers"), False, False),
            (".gemini/settings.json", ("mcpServers",), False, False),
            (".gemini/antigravity/mcp_config.json", ("mcpServers", "servers"), False, False),
            (".gemini/config/mcp_config.json", ("mcpServers", "servers"), False, False),
            (".agent/mcp.json", ("mcpServers", "servers"), False, False),
            ("opencode.json", ("mcp", "mcpServers"), True, False),
            ("opencode.jsonc", ("mcp", "mcpServers"), True, False),
            ("openclaw.json", ("mcpServers", "servers"), False, True),
            (".openclaw/openclaw.json", ("mcpServers", "servers"), False, True),
            (".openclaw/mcp.json", ("mcpServers", "servers"), False, True),
        )
        for rel, container_keys, allow_list_cmd, check_openclaw_nested in json_candidates:
            cfg_path = target_dir / rel
            if not (cfg_path.exists() or _is_symlink_or_junction(cfg_path)):
                continue
            _reject_symlink_or_junction_path(cfg_path, root=target_dir)
            if not cfg_path.is_file():
                continue
            seen_paths.add(cfg_path.resolve())
            change = _wrap_json_config_file(
                cfg_path,
                rel,
                container_keys,
                policy_path,
                write,
                launcher,
                allow_list_cmd=allow_list_cmd,
                allow_dict_cmd=True,
                check_openclaw_nested=check_openclaw_nested,
                root=target_dir,
            )
            if change is not None:
                changes.append(change)

        for codex_rel in (".codex/config.toml", "codex.toml"):
            codex_path = target_dir / codex_rel
            if not (codex_path.exists() or _is_symlink_or_junction(codex_path)):
                continue
            _reject_symlink_or_junction_path(codex_path, root=target_dir)
            if not codex_path.is_file():
                continue
            seen_paths.add(codex_path.resolve())
            change = _wrap_toml_config_file(
                codex_path,
                codex_rel,
                policy_path,
                write,
                launcher,
                root=target_dir,
            )
            if change is not None:
                changes.append(change)

    for raw_extra in extra_mcp_configs:
        checked_path = _reject_symlink_or_junction_path(raw_extra)
        if not checked_path.is_file():
            raise FileNotFoundError(f"Extra MCP config not found: {checked_path}")
        resolved_extra = checked_path.resolve()
        if resolved_extra in seen_paths:
            continue
        seen_paths.add(resolved_extra)

        is_external = not resolved_extra.is_relative_to(target_dir)
        if is_external:
            raw_pol = Path(policy_path).expanduser()
            eff_policy = str(
                raw_pol.resolve() if raw_pol.is_absolute() else (target_dir / raw_pol).resolve()
            )
            eff_workspace: str | None = str(target_dir)
            rel_label = resolved_extra.as_posix()
        else:
            eff_policy = policy_path
            eff_workspace = None
            rel_label = resolved_extra.relative_to(target_dir).as_posix()

        if resolved_extra.suffix.lower() == ".toml":
            change = _wrap_toml_config_file(
                resolved_extra,
                rel_label,
                eff_policy,
                write,
                launcher,
                workspace_root=eff_workspace,
                recheck_symlink_source=raw_extra,
            )
        else:
            name_low = resolved_extra.name.lower()
            if name_low in {"opencode.json", "opencode.jsonc"}:
                keys: tuple[str, ...] = ("mcp", "mcpServers")
                list_cmd = True
                openclaw_nested = False
            else:
                keys = ("mcpServers", "servers", "mcp", "context_servers")
                list_cmd = False
                openclaw_nested = True
            change = _wrap_json_config_file(
                resolved_extra,
                rel_label,
                keys,
                eff_policy,
                write,
                launcher,
                allow_list_cmd=list_cmd,
                allow_dict_cmd=True,
                check_openclaw_nested=openclaw_nested,
                workspace_root=eff_workspace,
                recheck_symlink_source=raw_extra,
            )
        if change is not None:
            changes.append(change)

    return changes


def _resolve_harden_clients(target_dir: Path, clients: Sequence[str]) -> tuple[str, ...]:
    resolved: list[str] = []
    detected_cache: tuple[str, ...] | None = None
    for client in clients:
        key = client.strip().lower()
        if not key:
            continue
        if key == "all":
            if detected_cache is None:
                detected_cache = detect_workspace_clients(target_dir)
            for core_client in CORE_HARDEN_CLIENTS:
                if core_client not in resolved:
                    resolved.append(core_client)
            for det_client in detected_cache:
                if det_client not in resolved:
                    resolved.append(det_client)
        elif key not in resolved:
            resolved.append(key)
    return tuple(resolved)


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

    for client in _resolve_harden_clients(target_dir, clients):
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
            oc_rel = (
                "opencode.jsonc"
                if not (target_dir / "opencode.json").exists()
                and (target_dir / "opencode.jsonc").is_file()
                else "opencode.json"
            )
            data = _load(oc_rel)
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
        elif client == "cursor":
            cursor_candidates = (
                ".cursor/permissions.json",
                ".cursor/cli.json",
                ".cursor/cli-config.json",
            )
            cursor_rels = [rel for rel in cursor_candidates if (target_dir / rel).is_file()]
            if not cursor_rels:
                cursor_rels = [".cursor/permissions.json"]
            for rel in cursor_rels:
                data = _load(rel)
                raw_perms = data.get("permissions")
                perms = raw_perms if isinstance(raw_perms, dict) else {}
                raw_deny = perms.get("deny")
                existing = {str(x) for x in raw_deny} if isinstance(raw_deny, list) else set()
                for rule in _CLAUDE_DENY_RULES:
                    if rule not in existing:
                        _add("cursor permissions.deny", rule)
                raw_term = data.get("terminalDenylist")
                existing_term = {str(x) for x in raw_term} if isinstance(raw_term, list) else set()
                for term_rule in _CURSOR_TERMINAL_DENYLIST:
                    if term_rule not in existing_term:
                        _add("cursor terminalDenylist", term_rule)
                raw_term_allow = data.get("terminalAllowlist")
                if isinstance(raw_term_allow, list):
                    for item in raw_term_allow:
                        if _is_dangerous_cursor_terminal_allow(str(item)):
                            _add("cursor terminalAllowlist removed", str(item))
        elif client == "gemini":
            data = _load(".gemini/settings.json")
            raw_tools = data.get("tools")
            tools_map: dict[str, Any] = raw_tools if isinstance(raw_tools, dict) else {}
            raw_exclude = tools_map.get("exclude")
            existing_ex = {str(x) for x in raw_exclude} if isinstance(raw_exclude, list) else set()
            for rule in _GEMINI_TOOLS_EXCLUDE:
                if rule not in existing_ex:
                    _add("gemini tools.exclude", rule)
            for key_label, raw_list in (
                ("gemini allowedTools removed", data.get("allowedTools")),
                ("gemini coreTools removed", data.get("coreTools")),
                ("gemini tools.allowed removed", tools_map.get("allowed")),
                ("gemini tools.core removed", tools_map.get("core")),
            ):
                if isinstance(raw_list, list):
                    for item in raw_list:
                        if _is_dangerous_gemini_tool_allow(str(item)):
                            _add(key_label, str(item))
    return plan


def harden_workspace(
    target: Path,
    clients: Sequence[str] = ("all",),
    policy_path: str = "mcpgov.yaml",
    wrap_stdio: bool = False,
    write: bool = False,
    launcher: Sequence[str] | None = None,
    extra_mcp_configs: Sequence[Path] = (),
) -> list[HardenChange]:
    """Generate unified diffs (and optionally apply atomically) for client hardening.

    Supports the 8 popular AI coding harnesses (``claude``, ``opencode``, ``codex``,
    ``vscode``, ``cursor``, ``gemini``, ``antigravity``, ``openclaw``). Passing ``"all"``
    applies the 4 core scaffolds plus any extended harness already present in ``target``
    without polluting empty repositories. Explicitly naming an extended harness
    creates/hardens its canonical config cleanly.

    ``launcher`` is the argv prefix used for wrapped stdio servers; by default it is
    resolved with :func:`mcpgov_launcher` (bare ``mcpgov`` when on PATH, otherwise
    ``<python> -m mcpgov``). ``extra_mcp_configs`` wraps explicit global/external MCP
    config files using absolute ``--policy`` and ``--workspace`` paths.
    """
    target_dir = target.resolve()
    single_handlers = {
        "claude": _harden_claude,
        "opencode": _harden_opencode,
        "codex": _harden_codex,
        "vscode": _harden_vscode,
        "gemini": _harden_gemini,
    }
    multi_handlers = {
        "cursor": _harden_cursor,
        "antigravity": _harden_antigravity,
        "openclaw": _harden_openclaw,
    }
    valid_clients = sorted({*single_handlers, *multi_handlers})
    changes: list[HardenChange] = []

    for key in _resolve_harden_clients(target_dir, clients):
        single = single_handlers.get(key)
        if single is not None:
            changes.append(single(target_dir, write))
            continue
        multi = multi_handlers.get(key)
        if multi is not None:
            changes.extend(multi(target_dir, write))
            continue
        valid = ", ".join(valid_clients)
        raise ValueError(f"Unsupported client {key!r}. Valid choices: {valid}")

    if wrap_stdio or extra_mcp_configs:
        resolved_launcher = list(launcher) if launcher else mcpgov_launcher()
        changes.extend(
            _wrap_stdio_configs(
                target_dir,
                policy_path,
                write,
                resolved_launcher,
                include_workspace_configs=wrap_stdio,
                extra_mcp_configs=extra_mcp_configs,
            )
        )

    return changes


def tighten_policy(
    policy_path: Path,
    audit_log_path: Path,
    write: bool = False,
    *,
    pubkey_path: Path | None = None,
    require_signatures: bool | None = None,
) -> tuple[str, dict[str, list[str]]]:
    """Shrink `allow_tools` in `mcpgov.yaml` to observed allowed tools from `.mcpgov/audit.jsonl`.

    Verifies the audit hash chain (and Ed25519 signatures when required) before
    shrinking ``allow_tools`` monotonically; never expands existing allowlists
    or re-enables tools listed in ``deny_tools``.

    Returns `(unified_diff, unused_tools_by_server)` where `unused_tools_by_server` maps each
    server name to `Granted - Observed`.
    """
    _reject_symlink_or_junction_path(policy_path)
    _reject_symlink_or_junction_path(audit_log_path)

    old_text = policy_path.read_text(encoding="utf-8")
    loaded = _safe_load_yaml_bounded(old_text, max_nodes=_TIGHTEN_MAX_YAML_NODES)
    if not isinstance(loaded, dict):
        raise ValueError(f"Policy file {policy_path} must be a YAML mapping")

    signing_cfg = loaded.get("signing")
    policy_requires_sig = isinstance(signing_cfg, Mapping) and bool(
        signing_cfg.get("enabled") or signing_cfg.get("require_signatures")
    )
    eff_pubkey = pubkey_path
    # A caller can demand signatures but never waive those the policy or a pubkey implies.
    eff_require = (
        True
        if policy_requires_sig or require_signatures or pubkey_path is not None
        else require_signatures
    )
    if eff_require and eff_pubkey is None:
        raw_kp = signing_cfg.get("key_path") if isinstance(signing_cfg, Mapping) else None
        if isinstance(raw_kp, str) and raw_kp.strip():
            kp = Path(raw_kp).expanduser()
            if not kp.is_absolute():
                kp = policy_path.parent / kp
            cand_pub = (
                kp.with_suffix(".pub.pem") if kp.suffix.lower() == ".pem" else Path(f"{kp}.pub.pem")
            )
        else:
            cand_pub = default_signing_key_dir() / f"{DEFAULT_SIGNING_KEY_NAME}.pub.pem"
        if cand_pub.is_file():
            eff_pubkey = cand_pub

    observed: dict[str, set[str]] = {}
    has_audit_log = audit_log_path.is_file()
    if has_audit_log:
        if eff_require and eff_pubkey is None:
            raise ValueError(
                "Refusing to tighten policy: signed audit log required but no Ed25519 "
                "public key was found"
            )
        audit_ok, audit_errs = verify_audit_jsonl(
            audit_log_path,
            pubkey_path=eff_pubkey,
            require_signatures=eff_require,
        )
        if not audit_ok:
            raise ValueError(
                f"Refusing to tighten policy from invalid audit log {audit_log_path}: "
                + "; ".join(audit_errs)
            )
        for raw_line in audit_log_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            rec = json.loads(line, object_pairs_hook=_json_object_no_duplicate_keys)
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

    updated = copy.deepcopy(loaded)
    servers = updated.get("servers")
    if not isinstance(servers, dict):
        servers = {}
        updated["servers"] = servers

    unused_by_server: dict[str, list[str]] = {}
    for srv_name, srv_cfg in servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        obs_set = observed.get(srv_name, set())
        deny_list = [str(t) for t in (srv_cfg.get("deny_tools") or [])]
        deny_set = set(deny_list)

        def _is_denied(
            tool_name: str,
            _deny_set: set[str] = deny_set,
            _deny_list: list[str] = deny_list,
        ) -> bool:
            return tool_name in _deny_set or any(
                fnmatch.fnmatchcase(tool_name.lower(), pat.lower()) for pat in _deny_list
            )

        allowed_obs = sorted(t for t in obs_set if not _is_denied(t))
        granted = [str(t) for t in (srv_cfg.get("allow_tools") or [])]
        is_wildcard_grant = "*" in granted

        if granted and not is_wildcard_grant:
            retained: list[str] = []
            used: set[str] = set()
            for tool_name in granted:
                matched = [
                    t for t in allowed_obs if t == tool_name or fnmatch.fnmatchcase(t, tool_name)
                ]
                if matched:
                    used.add(tool_name)
                retained.extend(t for t in matched if t not in retained)
            removed = sorted(set(granted) - used)
            if removed or granted != retained:
                if removed:
                    unused_by_server[srv_name] = removed
                srv_cfg["allow_tools"] = retained
                if not retained:
                    srv_cfg["default_allow_tools"] = False
        elif is_wildcard_grant or (has_audit_log and srv_cfg.get("default_allow_tools", True)):
            unused_by_server[srv_name] = ["*"]
            srv_cfg["allow_tools"] = allowed_obs
            if not allowed_obs:
                srv_cfg["default_allow_tools"] = False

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

    try:
        _reject_symlink_or_junction_path(log_path)
    except OSError as exc:
        errors.append(str(exc))
        return report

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

    try:
        raw_text = log_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"Audit log is unreadable or not valid UTF-8: {exc}")
        return report
    if not raw_text:
        if effective_require:
            errors.append(
                "Audit log is empty (0 entries) while Ed25519 signature verification is required"
            )
            return report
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
            record = json.loads(raw_line, object_pairs_hook=_json_object_no_duplicate_keys)
        except (ValueError, RecursionError) as exc:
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

        try:
            payload = nfc_canonicalize(
                {k: v for k, v in record.items() if k not in {"entry_sha256", "ed25519_sig"}}
            )
            canonical = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except (TypeError, ValueError, RecursionError) as exc:
            errors.append(f"Line {line_no}: non-canonical audit record ({exc})")
            expected_prev = entry_sha
            continue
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
                try:
                    sig_ok, sig_err = verify_sig_fn(record, pubkey, expected_key_id=expected_key_id)
                except (TypeError, ValueError, RecursionError) as exc:
                    sig_ok, sig_err = False, f"malformed record: {type(exc).__name__}"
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
    "ALL_HARNESS_CLIENTS",
    "CORE_HARDEN_CLIENTS",
    "DOTENV_TEMPLATE_NAMES",
    "EXTENDED_HARDEN_CLIENTS",
    "SECRET_DOTENV_NAMES",
    "HardenChange",
    "ParsedWrapInvocation",
    "PolicyConfig",
    "PolicyDefaults",
    "ServerPolicy",
    "SigningPolicy",
    "TaintPolicy",
    "describe_server_posture",
    "detect_workspace_clients",
    "discover_extra_config_servers",
    "harden_workspace",
    "init_policy",
    "load_policy",
    "load_policy_dict",
    "mcpgov_launcher",
    "mcpgov_on_user_path",
    "parse_mcpgov_wrap_invocation",
    "plan_client_rule_additions",
    "tighten_policy",
    "verify_audit_jsonl",
    "verify_audit_jsonl_detailed",
]
