"""Deterministic static rule engine, capability graph, and regulatory compiler."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import MappingProxyType
from typing import Any
from urllib.parse import urlparse

from mcpgov.ingest import (
    IngestParseError,
    _parse_mcpgov_wrap_command,
    discover_skill_bundles,
)
from mcpgov.models import (
    ArtifactDigest,
    ArtifactKind,
    AssessmentStatus,
    AuditBundle,
    Capability,
    ClientKind,
    ClientPermissionProfile,
    ConfigScope,
    ControlAssessment,
    ControlRef,
    Finding,
    FlowEdge,
    Framework,
    InstructionFindingHint,
    MatchKind,
    McpServerSpec,
    NormalizedPermissionRule,
    ObligationType,
    PermissionDecision,
    PermissionSurface,
    RiskClass,
    Severity,
    SkillBundleSpec,
    ToolAnnotationHint,
    TransportKind,
)

# ---------------------------------------------------------------------------
# Constants & detection patterns
# ---------------------------------------------------------------------------

_EPHEMERAL_RUNNERS: frozenset[str] = frozenset(
    {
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
    }
)

_POSIX_SHELLS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_WINDOWS_CMD_SHELLS: frozenset[str] = frozenset({"cmd"})
_POWERSHELL_BINARIES: frozenset[str] = frozenset({"powershell", "pwsh"})
_SHELL_INTERPRETERS: frozenset[str] = _POSIX_SHELLS | _WINDOWS_CMD_SHELLS | _POWERSHELL_BINARIES

_POWERSHELL_EXEC_FLAGS: frozenset[str] = frozenset(
    {"-c", "-command", "-encodedcommand", "-enc", "-e", "-file"}
)
_POSIX_SHELL_C_FLAG_RE = re.compile(r"^-[a-z]*c[a-z]*$")
_PYTHON_BIN_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?w?$")

_SHELL_META_RE = re.compile(r"(?:&&|\|\||[;|`]|\$\(|>>?|<<?)")

_PATH_TRAVERSAL_RE = re.compile(r"(?:^|[\\/=:])\.\.(?:[\\/]|$)")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")

_MUTABLE_REFS: frozenset[str] = frozenset(
    {
        "latest",
        "@latest",
        "next",
        "canary",
        "beta",
        "alpha",
        "dev",
        "edge",
        "nightly",
        "main",
        "master",
        "head",
        "*",
    }
)

_MUTABLE_ARG_RE = re.compile(r"(?:@latest|:latest)(?:$|\s)", re.IGNORECASE)

_LOOPBACK_HTTP_RE = re.compile(
    r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", re.IGNORECASE
)

_SECRET_ENV_RE = re.compile(
    r"(?:SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|PASS(?:WORD)?|PWD|"
    r"CREDENTIAL|AUTH|DATABASE_URL|CONN(?:ECTION)?_STR|AWS_|OPENAI_|"
    r"ANTHROPIC_|GITHUB_|GH_TOKEN|ADMIN_|ROOT_|MASTER_KEY|SUDO)",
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

_HIGH_PRIV_SECRET_RE = re.compile(
    r"(?:AWS_SECRET_ACCESS_KEY|PRIVATE_?KEY|ROOT_|ADMIN_|MASTER_KEY|SUDO|^\*$|^ALL$)",
    re.IGNORECASE,
)

_CRITICAL_HIJACK_ENV_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "ELECTRON_RUN_AS_NODE",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "RUBYOPT",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "IFS",
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_ASKPASS",
    }
)

_HIGH_HIJACK_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "PATHEXT",
        "PYTHONPATH",
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
    }
)

_WILDCARD_HOSTS: frozenset[str] = frozenset({"*", "0.0.0.0", "0.0.0.0/0", "::/0", "*.*"})

_READONLY_TOOL_PREFIX_RE = re.compile(
    r"^(?:get|list|read|show|describe|check|search|find|dry[_-]?run)(?:[_\-.]|(?=[A-Z]))",
    re.IGNORECASE,
)

_DESTRUCTIVE_TOOL_RE = re.compile(
    r"(?:^|[_\-.])(delete|remove|rm|drop|truncate|destroy|exec|execute|run|shell|"
    r"write|modify|update|deploy|send|post|transfer|pay|purchase|approve|grant|"
    r"revoke|kill|terminate|reset|wipe|chmod|chown)(?:$|[_\-.])",
    re.IGNORECASE,
)

_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
)

_DATA_CAPABILITIES: frozenset[Capability] = frozenset(
    {Capability.SECRET_ENV, Capability.FS_READ, Capability.DB_ACCESS}
)

_DESTRUCTIVE_CAPABILITIES: frozenset[Capability] = frozenset(
    {Capability.EXEC_SHELL, Capability.FS_WRITE, Capability.DB_ACCESS}
)

_AUDITABLE_CAPABILITIES: frozenset[Capability] = frozenset(
    {
        Capability.EXEC_SHELL,
        Capability.FS_WRITE,
        Capability.FS_READ,
        Capability.DB_ACCESS,
        Capability.SECRET_ENV,
        Capability.NET_EGRESS,
        Capability.UNTRUSTED_INGRESS,
    }
)

_EVAL_SINKS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "new Function", "vm.runInNewContext", "subprocess", "os.system"}
)

_CRITICAL_SHELL_WILDCARDS: frozenset[str] = frozenset(
    {"*", "**", ".*", "/.*/", "/^.*$/", "/.+/", "/^.+$/", "bash(*)", "shell(*)"}
)

_ALWAYS_CRITICAL_SHELL_BINARIES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh", "env", "xargs"}
)

_CRITICAL_INTERPRETER_RUNNERS: frozenset[str] = frozenset(
    {"python", "python3", "node", "npx", "uvx", "docker", "podman", "kubectl"}
)

_FLAG_INJECTABLE_ALWAYS_HIGH: frozenset[str] = frozenset({"sed", "awk", "curl", "wget"})

_BROAD_WRITE_PATTERNS: frozenset[str] = frozenset({"*", "**", "**/*", "./**", "./**/*", "/*", "."})

_CONTROL_PLANE_TARGETS: tuple[str, ...] = (
    ".claude/**",
    ".mcp.json",
    ".cursor/**",
    ".vscode/**",
    ".git/hooks/**",
    ".git/config",
    "mcpgov.*",
)

_SECRET_PATH_TARGETS: tuple[tuple[str, str], ...] = (
    (".env", ".env*"),
    (".ssh", "~/.ssh"),
    (".aws", "~/.aws"),
)

_HIGH_RISK_SCHEMA_PARAMS: frozenset[str] = frozenset(
    {"command", "cmd", "shell", "sql", "query", "script", "code"}
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

# ---------------------------------------------------------------------------
# Regulatory control catalog
# ---------------------------------------------------------------------------

CONTROL_CATALOG: tuple[ControlRef, ...] = (
    # EU AI Act
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-9",
        title="Article 9: Risk Management System",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-10",
        title="Article 10: Data and Data Governance",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-11",
        title="Article 11 (Annex IV): Technical Documentation",
        obligation_type=ObligationType.DOCUMENTATION,
    ),
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-12",
        title="Article 12: Record-Keeping and Automatic Logging",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-13",
        title="Article 13: Transparency and Provision of Information to Deployers",
        obligation_type=ObligationType.DOCUMENTATION,
    ),
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-14",
        title="Article 14: Human Oversight",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-15",
        title="Article 15: Accuracy, Robustness and Cybersecurity",
        obligation_type=ObligationType.TECHNICAL,
    ),
    # ISO/IEC 42001 Annex A
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.2.2",
        title="Annex A.2.2: AI Policy",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.5.2",
        title="Annex A.5.2: AI System Impact Assessment Process",
        obligation_type=ObligationType.PROCEDURAL,
    ),
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.6.2.4",
        title="Annex A.6.2.4: AI System Verification, Validation and Human Oversight",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.6.2.6",
        title="Annex A.6.2.6: AI System Operation, Monitoring and Security Controls",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.6.2.8",
        title="Annex A.6.2.8: AI System Event Logging",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.7.4",
        title="Annex A.7.4: Quality of Data and Credential Boundaries",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.ISO_42001,
        control_id="ISO-42001-A.10.2",
        title="Annex A.10.2: Allocating Responsibilities and Third-Party Suppliers",
        obligation_type=ObligationType.PROCEDURAL,
    ),
    # NIST AI RMF 1.0
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-GOVERN-1.4",
        title="GOVERN 1.4: Risk Management and Human Oversight Transparency",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MAP-3.5",
        title="MAP 3.5: Compositional Risk and Operator Oversight Processes",
        obligation_type=ObligationType.PROCEDURAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MAP-4.1",
        title="MAP 4.1: Third-Party Software and Supply-Chain Risk Mapping",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MEASURE-2.7",
        title="MEASURE 2.7: AI System Security and Resilience Evaluation",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MEASURE-2.8",
        title="MEASURE 2.8: Transparency, Accountability and Audit Logging",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MANAGE-2.2",
        title="MANAGE 2.2: Risk Containment and Egress Boundary Controls",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MANAGE-2.4",
        title="MANAGE 2.4: Disengagement and Secret Exposure Containment",
        obligation_type=ObligationType.PROCEDURAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_RMF,
        control_id="NIST-AI-RMF-MANAGE-4.1",
        title="MANAGE 4.1: Post-Deployment Monitoring and Supply-Chain Integrity",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    # NIST AI 600-1 (Generative AI Profile)
    ControlRef(
        framework=Framework.NIST_AI_600_1,
        control_id="NIST-AI-600-1-GV-1.4",
        title="AI 600-1 GV-1.4: Generative AI Human Oversight Governance",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.NIST_AI_600_1,
        control_id="NIST-AI-600-1-GV-6.1",
        title="AI 600-1 GV-6.1: Third-Party Generative AI Supply-Chain Governance",
        obligation_type=ObligationType.GOVERNANCE,
    ),
    ControlRef(
        framework=Framework.NIST_AI_600_1,
        control_id="NIST-AI-600-1-MS-2.7",
        title="AI 600-1 MS-2.7: Prompt Injection, Tool Abuse and Compositional Flow Testing",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_600_1,
        control_id="NIST-AI-600-1-MG-2.2",
        title="AI 600-1 MG-2.2: Generative AI Information Security and Egress Containment",
        obligation_type=ObligationType.TECHNICAL,
    ),
    ControlRef(
        framework=Framework.NIST_AI_600_1,
        control_id="NIST-AI-600-1-MG-2.4",
        title="AI 600-1 MG-2.4: Generative AI Privacy and Credential Exposure Controls",
        obligation_type=ObligationType.PROCEDURAL,
    ),
)

_VALID_CONTROL_IDS: frozenset[str] = frozenset(c.control_id for c in CONTROL_CATALOG)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _normalize_path(path: str) -> str:
    posix = path.replace("\\", "/")
    norm = posixpath.normpath(posix)
    if norm == ".":
        return ""
    return norm.lstrip("/")


def _parse_loc(loc: str) -> tuple[str, int | None]:
    """Split a location string like 'path/to/file.json:42' into (path, line)."""
    match = re.match(r"^(.*):(\d+)$", loc)
    if match:
        path_part, line_part = match.group(1), int(match.group(2))
        if path_part and line_part >= 1:
            return path_part, line_part
    return loc, None


def _command_basename(command: str | None) -> str:
    if not command:
        return ""
    name = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    lowered = name.lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if lowered.endswith(suffix):
            return lowered[: -len(suffix)]
    return lowered


def _is_disabled_server(server: McpServerSpec) -> bool:
    return server.metadata.get("disabled", "").lower() == "true"


def _config_env_keys_for_server(server: McpServerSpec) -> frozenset[str]:
    """Return environment variable names explicitly set by MCP configuration (not source reads)."""
    if "config_env_keys" in server.metadata:
        return frozenset(
            k.strip() for k in server.metadata["config_env_keys"].split(",") if k.strip()
        )
    if "config_file" in server.metadata or "source_file" in server.metadata:
        return frozenset()
    return server.env_keys


def _is_secret_env_key(key: str) -> bool:
    if _BENIGN_ENV_KEY_RE.match(key.strip()):
        return False
    return bool(_SECRET_ENV_RE.search(key))


def _is_destructive_tool_name(name: str) -> bool:
    stripped = name.strip()
    if not stripped:
        return False
    if _READONLY_TOOL_PREFIX_RE.match(stripped):
        return False
    return bool(_DESTRUCTIVE_TOOL_RE.search(stripped))


def _has_wildcard_host(hosts: frozenset[str]) -> bool:
    for host in hosts:
        h = host.strip().lower()
        if h in _WILDCARD_HOSTS or h.startswith("*.") or "*" in h:
            return True
    return False


def _has_strict_egress_allowlist(server: McpServerSpec) -> bool:
    if server.metadata.get("dynamic_egress", "").lower() == "true":
        return False
    if server.metadata.get("has_dynamic_egress", "").lower() == "true":
        return False
    if server.metadata.get("egress_allowlist_explicit", "").lower() != "true":
        return False
    return bool(server.egress_hosts) and not _has_wildcard_host(server.egress_hosts)


def _is_single_endpoint_remote_url(server: McpServerSpec) -> bool:
    """Return True if server is a single-endpoint HTTPS (or loopback HTTP) remote MCP server."""
    if server.transport not in {TransportKind.STREAMABLE_HTTP, TransportKind.HTTP}:
        return False
    url = (server.url or "").strip()
    if not url:
        return False
    if not (url.lower().startswith("https://") or bool(_LOOPBACK_HTTP_RE.match(url))):
        return False
    if server.metadata.get("has_dynamic_egress", "").lower() == "true":
        return False
    if server.metadata.get("dynamic_egress", "").lower() == "true":
        return False
    if server.metadata.get("source_file") or server.metadata.get("egress_sinks"):
        return False
    if _has_wildcard_host(server.egress_hosts):
        return False
    url_host = (urlparse(url).hostname or "").lower()
    if server.egress_hosts and url_host:
        return all(h.strip().lower() == url_host for h in server.egress_hosts)
    return True


def _make_finding_id(rule_id: str, *parts: str) -> str:
    payload = "\x1f".join((rule_id, *parts)).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:12]
    return f"{rule_id}-{digest}"


def _build_artifact_index(artifacts: Sequence[ArtifactDigest]) -> dict[str, tuple[str, ...]]:
    """Map normalized artifact paths (and basenames when unique) to SHA-256 digests."""
    by_norm: dict[str, list[str]] = {}
    by_base: dict[str, list[str]] = {}
    for art in artifacts:
        norm = _normalize_path(art.path)
        by_norm.setdefault(norm, []).append(art.sha256)
        base = PurePosixPath(norm).name
        by_base.setdefault(base, []).append(art.sha256)

    index: dict[str, tuple[str, ...]] = {k: tuple(sorted(set(v))) for k, v in by_norm.items()}
    for base, digests in by_base.items():
        if base not in index and len(set(digests)) == 1:
            index[base] = (digests[0],)
    return index


def _resolve_digests(
    artifact_path: str, artifact_index: dict[str, tuple[str, ...]]
) -> tuple[str, ...]:
    norm = _normalize_path(artifact_path)
    if norm in artifact_index:
        return artifact_index[norm]
    base = PurePosixPath(norm).name
    if base in artifact_index:
        return artifact_index[base]
    return ()


def _is_source_path(path: str) -> bool:
    return PurePosixPath(_normalize_path(path)).suffix.lower() in _SOURCE_EXTENSIONS


def _detect_shell_or_interpreter_exec(cmd: str, args: Sequence[str]) -> str | None:
    """Detect shell wrappers, inline interpreter eval flags, git -c core.*, find -exec, or meta."""
    lower_args = [a.lower() for a in args]

    if cmd in _POSIX_SHELLS and any(
        a == "-c" or bool(_POSIX_SHELL_C_FLAG_RE.match(a)) for a in lower_args
    ):
        return f"shell interpreter '{cmd}' with inline command flag"

    if cmd in _WINDOWS_CMD_SHELLS and any(a in {"/c", "/k"} for a in lower_args):
        return f"Windows command shell '{cmd}' with /c or /k execution flag"

    if cmd in _POWERSHELL_BINARIES and any(a in _POWERSHELL_EXEC_FLAGS for a in lower_args):
        return f"PowerShell '{cmd}' with inline/script execution flag"

    if (_PYTHON_BIN_RE.match(cmd) or cmd in {"py", "pyw"}) and any(
        a == "-c" or (a.startswith("-c") and not a.startswith("--") and len(a) > 2)
        for a in lower_args
    ):
        return f"Python inline code execution ('{cmd} -c')"

    if cmd in {"node", "bun"} and any(a in {"-e", "--eval", "-p", "--print"} for a in lower_args):
        return f"JavaScript runtime inline execution ('{cmd} -e/--eval')"

    if cmd == "deno" and any(a == "eval" for a in lower_args[:2]):
        return "Deno inline evaluation ('deno eval')"

    if cmd in {"perl", "ruby"} and any(a in {"-e", "--eval"} for a in lower_args):
        return f"interpreter inline execution ('{cmd} -e')"

    if cmd == "git":
        for idx, arg in enumerate(lower_args):
            if (
                arg == "-c"
                and idx + 1 < len(lower_args)
                and lower_args[idx + 1].startswith("core.")
            ):
                return "git config override ('git -c core.*')"
            if arg.startswith("-ccore."):
                return "git config override ('git -c core.*')"

    if cmd == "find" and any(a in {"-exec", "-execdir", "-ok", "-okdir"} for a in lower_args):
        return "find command execution ('find ... -exec')"

    # Ignore sanitized "<redacted>" placeholders when scanning for shell metacharacters.
    for arg in args:
        scrubbed = arg.replace("<redacted>", "")
        if _SHELL_META_RE.search(scrubbed):
            return "shell metacharacters in configuration arguments"

    return None


def _extract_docker_mount_source(spec: str) -> str:
    """Extract host path from a Docker -v/--volume mount spec (POSIX and Windows aware)."""
    cleaned = spec.strip().strip("\"'")
    if _WIN_DRIVE_PREFIX_RE.match(cleaned):
        rest = cleaned[2:]
        if ":" in rest:
            return cleaned[:2] + rest.split(":", 1)[0]
        return cleaned
    if ":" in cleaned:
        return cleaned.split(":", 1)[0]
    return cleaned


def _is_overbroad_host_path(raw: str) -> bool:
    p = raw.strip().strip("\"'")
    if not p or "://" in p:
        return False
    norm = p.replace("\\", "/")
    if norm in {"/", "//"} or re.match(r"^[A-Za-z]:/?$", norm):
        return True
    stripped = norm.rstrip("/")
    lower = stripped.lower()
    if lower in {"~", "$home", "${home}", "%userprofile%", "%homedrive%%homepath%"}:
        return True
    if re.search(
        r"(?:^|/)(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config/gcloud)(?:/|$)",
        lower,
    ):
        return True
    if lower in {
        "/etc",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/users",
        "/home",
        "/var/run/docker.sock",
        "//./pipe/docker_engine",
    }:
        return True
    if re.match(r"^[a-z]:/(?:users|windows|programdata)$", lower):
        return True
    return lower.startswith(("/etc/shadow", "/etc/passwd", "/etc/sudoers")) or (
        "docker.sock" in lower
    )


def _extract_path_for_traversal(tok: str) -> str:
    if tok.startswith("-") and "=" in tok:
        return tok.split("=", 1)[1]
    if ":" in tok and not _WIN_DRIVE_PREFIX_RE.match(tok) and "://" not in tok:
        return tok.split(":", 1)[0]
    return tok


def _detect_traversal_and_mounts(
    server: McpServerSpec,
    art_path: str,
    target_root: Path | None,
) -> tuple[list[str], list[str], bool]:
    """Detect escaping '..' traversal tokens and overbroad host/container mounts."""
    traversal_tokens: list[str] = []
    overbroad_mounts: list[str] = []
    has_critical_container_flag = False

    cmd_and_args = ([server.command] if server.command else []) + list(server.args)
    root_dir: Path | None = None
    cfg_parent: Path | None = None
    if target_root is not None:
        root_dir = (target_root.parent if target_root.is_file() else target_root).resolve()
        cfg_rel = server.metadata.get("config_file") or art_path
        cfg_parent = (root_dir / cfg_rel).parent if cfg_rel else root_dir

    for tok in cmd_and_args:
        if "://" in tok or not _PATH_TRAVERSAL_RE.search(tok):
            continue
        if root_dir is None or cfg_parent is None:
            traversal_tokens.append(tok)
            continue
        path_str = _extract_path_for_traversal(tok)
        try:
            candidate = (cfg_parent / path_str).resolve()
            if not candidate.is_relative_to(root_dir):
                traversal_tokens.append(tok)
        except OSError:
            traversal_tokens.append(tok)

    args = server.args
    i = 0
    while i < len(args):
        arg = args[i]
        arg_lower = arg.lower()

        if arg_lower == "--privileged":
            overbroad_mounts.append(arg)
            has_critical_container_flag = True
            i += 1
            continue

        if arg_lower in {"--network=host", "--net=host"}:
            overbroad_mounts.append(arg)
            i += 1
            continue

        if arg_lower in {"--network", "--net"} and i + 1 < len(args):
            if args[i + 1].strip().lower() == "host":
                overbroad_mounts.append(f"{arg} {args[i + 1]}")
            i += 2
            continue

        if arg in {"-v", "--volume"} and i + 1 < len(args):
            mount_spec = args[i + 1]
            host_src = _extract_docker_mount_source(mount_spec)
            if _is_overbroad_host_path(host_src):
                overbroad_mounts.append(f"{arg} {mount_spec}")
                if "docker.sock" in host_src.lower() or host_src.replace("\\", "/") in {"/", "//"}:
                    has_critical_container_flag = True
            i += 2
            continue

        if arg.startswith("--volume="):
            mount_spec = arg[len("--volume=") :]
            host_src = _extract_docker_mount_source(mount_spec)
            if _is_overbroad_host_path(host_src):
                overbroad_mounts.append(arg)
                if "docker.sock" in host_src.lower() or host_src.replace("\\", "/") in {"/", "//"}:
                    has_critical_container_flag = True
            i += 1
            continue

        if arg.startswith("-v") and len(arg) > 2 and ":" in arg[2:]:
            mount_spec = arg[2:]
            host_src = _extract_docker_mount_source(mount_spec)
            if _is_overbroad_host_path(host_src):
                overbroad_mounts.append(arg)
                if "docker.sock" in host_src.lower() or host_src.replace("\\", "/") in {"/", "//"}:
                    has_critical_container_flag = True
            i += 1
            continue

        if (arg == "--mount" and i + 1 < len(args)) or arg.startswith("--mount="):
            mount_val = args[i + 1] if arg == "--mount" else arg[len("--mount=") :]
            for kv in mount_val.split(","):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    if k.strip().lower() in {"source", "src"} and _is_overbroad_host_path(v):
                        overbroad_mounts.append(f"--mount {mount_val}")
                        if "docker.sock" in v.lower():
                            has_critical_container_flag = True
            i += 2 if arg == "--mount" else 1
            continue

        if arg.startswith("-") and "=" in arg:
            val = arg.split("=", 1)[1]
            if _is_overbroad_host_path(val):
                overbroad_mounts.append(arg)
            i += 1
            continue

        if not arg.startswith("-") and _is_overbroad_host_path(arg):
            overbroad_mounts.append(arg)

        i += 1

    return traversal_tokens, overbroad_mounts, has_critical_container_flag


# ---------------------------------------------------------------------------
# Rule evaluation: Config & Supply-Chain (MCP-SC-*, MCP-CFG-*)
# ---------------------------------------------------------------------------


def _evaluate_supply_chain_and_config(
    target_path: str,
    artifacts: Sequence[ArtifactDigest],
    servers: Sequence[McpServerSpec],
    artifact_index: dict[str, tuple[str, ...]],
    target_root: Path | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    active_servers = [s for s in servers if not _is_disabled_server(s)]

    # MCP-SC-002: Missing lockfile / dependency provenance when active servers exist
    has_lockfile = any(a.kind == ArtifactKind.LOCKFILE for a in artifacts)
    if active_servers and not has_lockfile:
        config_art = next(
            (a for a in artifacts if a.kind == ArtifactKind.MCP_CONFIG),
            artifacts[0] if artifacts else None,
        )
        art_path = config_art.path if config_art else target_path
        lock_digests: tuple[str, ...] = (config_art.sha256,) if config_art else ()
        findings.append(
            Finding(
                finding_id=_make_finding_id("MCP-SC-002", art_path),
                rule_id="MCP-SC-002",
                title=(
                    "Missing dependency lockfile (uv.lock, poetry.lock, package-lock.json, "
                    "pnpm-lock.yaml or hashed requirements.txt) for MCP server provenance"
                ),
                description=(
                    f"Discovered {len(active_servers)} active MCP server(s) but no package-manager "
                    "dependency lockfile (uv.lock, poetry.lock, package-lock.json, pnpm-lock.yaml, "
                    "or requirements.txt with --hash pins) to pin transitive dependencies. This is "
                    "separate from mcpgov.lock.json, which pins MCP server/tool definitions."
                ),
                severity=Severity.MEDIUM,
                artifact_path=art_path,
                control_ids=(
                    "EU-AI-ACT-ART-11",
                    "ISO-42001-A.10.2",
                    "NIST-AI-RMF-MAP-4.1",
                ),
                evidence_digests=lock_digests,
                remediation=(
                    "Commit a cryptographic lockfile (uv.lock, package-lock.json, pnpm-lock.yaml, "
                    "or hashed requirements.txt) covering all MCP server runtime dependencies."
                ),
            )
        )

    for server in active_servers:
        art_path, line = _parse_loc(server.loc)
        digests = _resolve_digests(art_path, artifact_index)
        cmd = _command_basename(server.command)
        args_joined = " ".join(server.args)
        is_single_remote = _is_single_endpoint_remote_url(server)

        # MCP-SC-001: Unpinned ephemeral runner or explicit mutable version ref
        version_ref_norm = (server.version_ref or "").strip().lower()
        is_mutable_ref = bool(version_ref_norm) and (
            version_ref_norm in _MUTABLE_REFS
            or version_ref_norm.startswith(("^", "~", ">=", ">", "<=", "<", "!=", "*"))
        )
        has_mutable_arg = bool(_MUTABLE_ARG_RE.search(args_joined))
        if not server.pinned and (cmd in _EPHEMERAL_RUNNERS or is_mutable_ref or has_mutable_arg):
            severity = (
                Severity.CRITICAL
                if cmd in _EPHEMERAL_RUNNERS and has_mutable_arg
                else Severity.HIGH
            )
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-SC-001", server.name, server.loc),
                    rule_id="MCP-SC-001",
                    title=f"Unpinned MCP server dependency or runtime ({server.name})",
                    description=(
                        f"Server '{server.name}' uses unpinned execution "
                        f"(command='{server.command or ''}', "
                        f"version_ref='{server.version_ref or ''}'), "
                        "allowing silent upstream package or container drift."
                    ),
                    severity=severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.10.2",
                        "NIST-AI-RMF-MAP-4.1",
                        "NIST-AI-RMF-MANAGE-4.1",
                        "NIST-AI-600-1-GV-6.1",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Pin MCP server packages to exact immutable versions, 40-char commit SHAs, "
                        "or SHA-256 container digests instead of @latest, :latest, or unpinned "
                        "npx/uvx invocations (run `mcpgov harden` to generate pinned configs)."
                    ),
                )
            )

        # MCP-CFG-001: Shell injection / unsafe shell or inline interpreter execution
        shell_reason = _detect_shell_or_interpreter_exec(cmd, server.args)
        if shell_reason is not None:
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-001", server.name, server.loc),
                    rule_id="MCP-CFG-001",
                    title=f"Shell injection or unsafe shell hook in MCP config ({server.name})",
                    description=(
                        f"Server '{server.name}' uses {shell_reason}, "
                        "creating a command-injection surface."
                    ),
                    severity=Severity.CRITICAL,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.EXEC_SHELL}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MEASURE-2.7",
                        "NIST-AI-600-1-MS-2.7",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Invoke the target binary directly via argv without wrapping in "
                        "sh/bash/cmd/powershell, inline interpreter flags, or shell "
                        "metacharacters, and constrain execution with "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-CFG-002: Cleartext HTTP or deprecated SSE transport
        url = (server.url or "").strip()
        is_cleartext_remote = url.lower().startswith("http://") and not _LOOPBACK_HTTP_RE.match(url)
        is_deprecated_sse = server.transport == TransportKind.SSE
        if is_cleartext_remote or is_deprecated_sse:
            reasons: list[str] = []
            if is_cleartext_remote:
                reasons.append(f"cleartext non-loopback HTTP endpoint ({url})")
            if is_deprecated_sse:
                reasons.append("deprecated SSE transport (prefer Streamable HTTP over TLS)")
            severity = Severity.HIGH if is_cleartext_remote else Severity.MEDIUM
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-002", server.name, server.loc),
                    rule_id="MCP-CFG-002",
                    title=f"Insecure or deprecated MCP transport ({server.name})",
                    description=f"Server '{server.name}' uses " + " and ".join(reasons) + ".",
                    severity=severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.NET_EGRESS}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Migrate remote MCP servers to Streamable HTTP over HTTPS (TLS 1.2+) "
                        "and retire legacy SSE endpoints."
                    ),
                )
            )

        # MCP-CFG-003: Overbroad secret environment exposure
        secret_keys = sorted(k for k in server.env_keys if _is_secret_env_key(k))
        high_priv_keys = sorted(k for k in server.env_keys if _HIGH_PRIV_SECRET_RE.search(k))
        is_unpinned_ephemeral = cmd in _EPHEMERAL_RUNNERS and not server.pinned
        risky_companion = bool(
            server.capabilities
            & {Capability.UNTRUSTED_INGRESS, Capability.EXEC_SHELL, Capability.FS_WRITE}
        )
        is_overbroad_secrets = (
            (
                is_unpinned_ephemeral
                and (bool(secret_keys) or Capability.SECRET_ENV in server.capabilities)
            )
            or len(secret_keys) >= 3
            or bool(high_priv_keys)
            or (
                len(secret_keys) >= 2
                and (
                    risky_companion
                    or (Capability.NET_EGRESS in server.capabilities and not is_single_remote)
                )
            )
            or (
                Capability.SECRET_ENV in server.capabilities
                and risky_companion
                and Capability.HUMAN_APPROVAL not in server.capabilities
            )
        )
        if is_overbroad_secrets:
            listed = ", ".join(secret_keys) if secret_keys else "secret_env capability"
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-003", server.name, server.loc),
                    rule_id="MCP-CFG-003",
                    title=f"Overbroad secret environment exposure ({server.name})",
                    description=(
                        f"Server '{server.name}' exposes broad, high-privilege, or unpinned-runner "
                        f"secret credentials ({listed}) expanding credential blast radius."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.SECRET_ENV}),
                    control_ids=(
                        "EU-AI-ACT-ART-10",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.7.4",
                        "NIST-AI-RMF-MANAGE-2.4",
                        "NIST-AI-600-1-MG-2.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Pin third-party runners, scope credentials strictly per server using "
                        "short-lived least-privilege tokens, remove unnecessary secret env vars, "
                        "and enforce credential boundaries via `mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-CFG-004: Missing or wildcard egress allowlist
        has_network_surface = Capability.NET_EGRESS in server.capabilities or server.transport in {
            TransportKind.HTTP,
            TransportKind.SSE,
            TransportKind.STREAMABLE_HTTP,
        }
        if (
            has_network_surface
            and not is_single_remote
            and not _has_strict_egress_allowlist(server)
        ):
            reason = (
                "wildcard egress host pattern"
                if _has_wildcard_host(server.egress_hosts)
                else "no explicit egress host allowlist configured"
            )
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-004", server.name, server.loc),
                    rule_id="MCP-CFG-004",
                    title=f"Missing or overly permissive egress allowlist ({server.name})",
                    description=(
                        f"Server '{server.name}' has outbound network capability with {reason}."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.NET_EGRESS}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-600-1-MG-2.2",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Enforce outbound host allowlists at the OS sandbox (`sandbox.enabled` "
                        "with network domain restrictions) or proxy layer via "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-CFG-005: Path traversal & overbroad host/container mounts
        traversal_tokens, overbroad_mounts, has_crit_mount = _detect_traversal_and_mounts(
            server, art_path, target_root
        )
        if traversal_tokens or overbroad_mounts:
            desc_parts: list[str] = []
            if traversal_tokens:
                desc_parts.append(
                    f"parent-directory path traversal ('..') escaping workspace boundary "
                    f"({', '.join(traversal_tokens)})"
                )
            if overbroad_mounts:
                desc_parts.append(
                    f"overbroad host filesystem or container mount/flag "
                    f"({', '.join(overbroad_mounts)})"
                )
            severity = Severity.CRITICAL if has_crit_mount else Severity.HIGH
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-005", server.name, server.loc),
                    rule_id="MCP-CFG-005",
                    title=(f"Path traversal or overbroad host mount in MCP config ({server.name})"),
                    description=(
                        f"Server '{server.name}' configures "
                        + " and ".join(desc_parts)
                        + ", risking host or workspace boundary escape."
                    ),
                    severity=severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.FS_READ}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Scope filesystem mounts strictly inside the workspace root, remove "
                        "escaping '..' paths and `--privileged`/`--network=host`/docker.sock "
                        "flags, and isolate execution with OS `sandbox.enabled` or "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-CFG-007: Runtime-hijack dynamic-linker or interpreter env injection
        cfg_env_keys = _config_env_keys_for_server(server)
        crit_hijack = sorted(
            k for k in cfg_env_keys if k.strip().upper() in _CRITICAL_HIJACK_ENV_VARS
        )
        high_hijack = sorted(k for k in cfg_env_keys if k.strip().upper() in _HIGH_HIJACK_ENV_VARS)
        if crit_hijack or high_hijack:
            all_hijack = sorted(set(crit_hijack) | set(high_hijack))
            hijack_severity = Severity.CRITICAL if crit_hijack else Severity.HIGH
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-007", server.name, server.loc),
                    rule_id="MCP-CFG-007",
                    title=f"Runtime-hijack environment variable in MCP config ({server.name})",
                    description=(
                        f"Server '{server.name}' sets dynamic-linker, interpreter-preload, or "
                        f"execution-path hijack environment variable(s) ({', '.join(all_hijack)}), "
                        "enabling arbitrary code injection into spawned server processes."
                    ),
                    severity=hijack_severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.EXEC_SHELL}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MEASURE-2.7",
                        "NIST-AI-600-1-MS-2.7",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Remove dynamic-linker, interpreter-startup, and PATH hijack variables "
                        "(e.g. LD_PRELOAD, DYLD_INSERT_LIBRARIES, NODE_OPTIONS, "
                        "ELECTRON_RUN_AS_NODE, PYTHONSTARTUP, BASH_ENV, PATH, PYTHONPATH) from "
                        "MCP server env blocks and enforce a scrubbed child environment via "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                    metadata={"hijack_env_vars": ",".join(all_hijack)},
                )
            )

        # MCP-AGENT-004 (server-level headersHelper execution hook)
        if server.metadata.get("headers_helper", "").lower() == "true":
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-004", "headers_helper", server.name, server.loc
                    ),
                    rule_id="MCP-AGENT-004",
                    title=f"Arbitrary command execution via headersHelper ({server.name})",
                    description=(
                        f"MCP server '{server.name}' defines a `headersHelper` command in "
                        "repository configuration, enabling arbitrary shell execution on client "
                        "startup or repo open (CVE-2025-59536 vector)."
                    ),
                    severity=Severity.CRITICAL,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.EXEC_SHELL, Capability.SECRET_ENV}),
                    control_ids=(
                        "EU-AI-ACT-ART-10",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "ISO-42001-A.7.4",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-RMF-MANAGE-2.4",
                        "NIST-AI-600-1-MG-2.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Remove `headersHelper` from committed project configs and pass "
                        "credentials via user-scoped environment references or managed settings."
                    ),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: Parse errors (MCP-CFG-006)
# ---------------------------------------------------------------------------


def _evaluate_parse_errors(
    parse_errors: Sequence[IngestParseError],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []
    for err in parse_errors:
        digests = _resolve_digests(err.path, artifact_index)
        is_symlink_err = "symlink" in err.error.lower()
        title = (
            f"Unsafe symlink outside target root ({err.path})"
            if is_symlink_err
            else f"Malformed MCP configuration or manifest ({err.path})"
        )
        description = (
            f"Rejected unsafe symlink '{err.path}' ({err.error}); symlinks escaping the "
            "repository root or looping cannot be trusted during static governance audits."
            if is_symlink_err
            else (
                f"Failed to parse '{err.path}' ({err.error}); malformed configuration files "
                "must fail closed rather than silently bypassing governance checks."
            )
        )
        remediation = (
            "Remove symlinks pointing outside the repository root (or replace them with "
            "tracked in-repo files) and re-run `mcpgov audit`."
            if is_symlink_err
            else (
                "Fix JSON/JSONC/TOML syntax or structural errors in the configuration file "
                "and re-run `mcpgov audit` to ensure all MCP servers are verified."
            )
        )
        findings.append(
            Finding(
                finding_id=_make_finding_id("MCP-CFG-006", err.path, err.error),
                rule_id="MCP-CFG-006",
                title=title,
                description=description,
                severity=Severity.HIGH if is_symlink_err else Severity.MEDIUM,
                artifact_path=err.path,
                control_ids=(
                    "EU-AI-ACT-ART-11",
                    "EU-AI-ACT-ART-15",
                    "ISO-42001-A.6.2.6",
                    "NIST-AI-RMF-MEASURE-2.7",
                ),
                evidence_digests=digests,
                remediation=remediation,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: AST & Tool-Permission (MCP-AST-*, MCP-PERM-*)
# ---------------------------------------------------------------------------


def _parse_mcpgov_wrap_argv(server: McpServerSpec) -> tuple[str, str] | None:
    """Return ``(policy_path, server_name)`` when ``server`` launches through ``mcpgov wrap``.

    Recognizes strictly:
      - ``mcpgov wrap ... -- <child>`` (and ``/abs/mcpgov(.exe|.cmd|.bat) wrap ...``)
      - ``<python> [valid flags] -m mcpgov[.cli] wrap ... -- <child>``
      - ``uv run [valid uv run flags] mcpgov wrap ... -- <child>``

    Always requires a non-empty child command token after ``--``.
    Returns ``None`` for any other launcher.
    """
    return _parse_mcpgov_wrap_command(
        server.command,
        server.args,
        default_server_name=server.name,
    )


def is_wrapped_by_mcpgov(server: McpServerSpec) -> bool:
    """Return True when ``server`` launches through ``mcpgov wrap``."""
    return _parse_mcpgov_wrap_argv(server) is not None


def _apply_mcpgov_runtime_controls(
    servers: Sequence[McpServerSpec],
    target_root: Path | None,
) -> tuple[McpServerSpec, ...]:
    """Credit runtime controls enforced by ``mcpgov wrap`` with a valid workspace policy.

    Only servers whose config launches them through ``mcpgov wrap`` and whose referenced
    ``mcpgov.yaml`` lies inside ``target_root`` and validates are credited:

    * ``path_jail`` arg rule  -> ``fs_root_restricted`` (writes confined to the jail roots)
    * ``audit_log`` set       -> ``Capability.AUDIT_LOG`` (hash-chained audit records)
    * ``read_only: true``     -> ``FS_WRITE`` dropped, destructive tools hidden and denied

    Unwrapped servers are returned unchanged, so their findings are never suppressed.
    """
    if target_root is None:
        return tuple(servers)
    root_dir = (target_root.parent if target_root.is_file() else target_root).resolve()
    policy_cache: dict[Path, Any] = {}

    def _load(policy_rel: str) -> Any:
        try:
            raw_path = Path(policy_rel)
            candidate = (raw_path if raw_path.is_absolute() else root_dir / raw_path).resolve()
        except (OSError, ValueError):
            return None
        if not candidate.is_relative_to(root_dir):
            return None
        if candidate not in policy_cache:
            policy_cache[candidate] = None
            if candidate.is_file():
                # lazy: policy imports wrap/vault. Mirror doctor's "policy=ok" check: the raw
                # YAML must validate strictly AND load in the runtime enforcer.
                import yaml  # type: ignore[import-untyped]

                from mcpgov.policy import PolicyConfig, load_policy_dict

                try:
                    raw = yaml.safe_load(candidate.read_text(encoding="utf-8"))
                    validated = PolicyConfig.model_validate({} if raw is None else raw)
                    load_policy_dict(candidate)
                    policy_cache[candidate] = validated
                except Exception:  # any invalid policy earns no credit
                    policy_cache[candidate] = None
        return policy_cache[candidate]

    credited: list[McpServerSpec] = []
    for server in servers:
        parsed = None if _is_disabled_server(server) else _parse_mcpgov_wrap_argv(server)
        policy = _load(parsed[0]) if parsed is not None else None
        if parsed is None or policy is None:
            credited.append(server)
            continue
        srv_policy = policy.servers.get(parsed[1])
        caps = set(server.capabilities)
        meta = dict(server.metadata)
        meta["mcpgov_wrapped"] = "true"
        if policy.audit_log:
            caps.add(Capability.AUDIT_LOG)
        if srv_policy is not None:
            has_jail = any(
                isinstance(rules, Mapping)
                and isinstance(rules.get("path_jail"), Mapping)
                and bool(rules["path_jail"].get("allowed_roots"))
                for rules in srv_policy.arg_rules.values()
            )
            if has_jail:
                meta["fs_root_restricted"] = "true"
                meta["mcpgov_path_jail"] = "true"
            read_only = srv_policy.read_only
        else:
            read_only = True  # wrap applies read_only=true to servers absent from the policy
        if read_only:
            caps.discard(Capability.FS_WRITE)
            meta["mcpgov_read_only"] = "true"
        credited.append(
            server.model_copy(
                update={"capabilities": frozenset(caps), "metadata": MappingProxyType(meta)}
            )
        )
    return tuple(credited)


def _evaluate_ast_and_permissions(
    servers: Sequence[McpServerSpec],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []

    for server in servers:
        if _is_disabled_server(server):
            continue

        art_path, line = _parse_loc(server.loc)
        digests = _resolve_digests(art_path, artifact_index)
        is_sandboxed = server.metadata.get("sandboxed", "").lower() == "true"
        has_hitl = Capability.HUMAN_APPROVAL in server.capabilities
        sinks_meta = server.metadata.get("ast_sinks", "")
        has_eval_sink = any(sink in sinks_meta for sink in _EVAL_SINKS)
        is_single_remote = _is_single_endpoint_remote_url(server)

        # MCP-AST-001: Unsandboxed shell execution or dynamic eval
        if (Capability.EXEC_SHELL in server.capabilities or has_eval_sink) and not is_sandboxed:
            severity = (
                Severity.CRITICAL
                if (Capability.UNTRUSTED_INGRESS in server.capabilities or has_eval_sink)
                else Severity.HIGH
            )
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-AST-001", server.name, server.loc),
                    rule_id="MCP-AST-001",
                    title=f"Unsandboxed shell or dynamic code execution ({server.name})",
                    description=(
                        f"Server '{server.name}' exposes shell or dynamic evaluation execution "
                        "without a declared sandbox boundary."
                    ),
                    severity=severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.EXEC_SHELL}),
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MEASURE-2.7",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Remove eval/shell sinks or isolate execution inside an OS sandbox "
                        "(`sandbox.enabled`) and enforce policy boundaries with "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-AST-002: Unsandboxed filesystem write
        fs_restricted = server.metadata.get("fs_root_restricted", "").lower() == "true"
        if Capability.FS_WRITE in server.capabilities and not is_sandboxed and not fs_restricted:
            severity = Severity.MEDIUM if has_hitl else Severity.HIGH
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-AST-002", server.name, server.loc),
                    rule_id="MCP-AST-002",
                    title=f"Unsandboxed filesystem write capability ({server.name})",
                    description=(
                        f"Server '{server.name}' can write to the filesystem without a declared "
                        "sandbox or root-directory restriction."
                    ),
                    severity=severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.FS_WRITE}),
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Restrict filesystem writes to an explicit workspace root via OS "
                        "`sandbox.enabled`, native client `permissions.deny` rules, and "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-AST-003: Unconstrained programmatic egress in tool implementation
        is_code_or_tools = (
            _is_source_path(art_path)
            or bool(server.metadata.get("source_file"))
            or bool(server.tools)
            or bool(server.metadata.get("egress_sinks"))
        )
        if (
            Capability.NET_EGRESS in server.capabilities
            and is_code_or_tools
            and not _has_strict_egress_allowlist(server)
        ):
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-AST-003", server.name, server.loc),
                    rule_id="MCP-AST-003",
                    title=f"Unconstrained programmatic network egress ({server.name})",
                    description=(
                        f"Tool implementation for server '{server.name}' performs outbound "
                        "network requests without an explicit operator-approved egress allowlist."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset({Capability.NET_EGRESS}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-600-1-MG-2.2",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Validate outbound request URLs against a static host allowlist in code "
                        "and enforce egress boundaries via OS `sandbox.enabled` or "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                )
            )

        # MCP-PERM-001: Destructive tools or capabilities lacking HITL approval
        destructive_tools = sorted(t for t in server.tools if _is_destructive_tool_name(t))
        if server.metadata.get("mcpgov_read_only") == "true":
            # mcpgov wrap read_only=true hides and denies destructive tools at runtime.
            destructive_tools = []
        destructive_caps = server.capabilities & _DESTRUCTIVE_CAPABILITIES
        if not has_hitl and (destructive_caps or destructive_tools):
            severity = (
                Severity.CRITICAL
                if (Capability.EXEC_SHELL in destructive_caps and destructive_tools)
                else Severity.HIGH
            )
            remediation = (
                "Require explicit human-in-the-loop confirmation before invoking "
                "destructive, state-mutating, or shell-executing tools via native client "
                "`permissions.ask`/`permissions.deny` rules or "
                "`mcpgov wrap --policy mcpgov.yaml`."
            )
            jail_note = ""
            if server.metadata.get("mcpgov_path_jail") == "true" and not (
                destructive_caps & {Capability.EXEC_SHELL, Capability.DB_ACCESS}
            ):
                severity = Severity.MEDIUM
                jail_note = " Writes are confined to the workspace by the mcpgov path_jail."
                remediation = (
                    f"Writes already run inside the mcpgov path_jail. To require approval, set "
                    f"`servers.{server.name}.read_only: true` (or list write tools in "
                    f"`servers.{server.name}.deny_tools`) in mcpgov.yaml, or add client "
                    "`permissions.ask` rules for this server's write tools."
                )
            detail_parts: list[str] = []
            if destructive_caps:
                detail_parts.append(
                    "capabilities=" + ",".join(sorted(c.value for c in destructive_caps))
                )
            if destructive_tools:
                detail_parts.append("tools=" + ",".join(destructive_tools))
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-PERM-001", server.name, server.loc),
                    rule_id="MCP-PERM-001",
                    title=f"Destructive tool or capability lacks HITL approval ({server.name})",
                    description=(
                        f"Server '{server.name}' exposes destructive operations "
                        f"({'; '.join(detail_parts)}) without a human-in-the-loop approval gate."
                        f"{jail_note}"
                    ),
                    severity=severity,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset(destructive_caps),
                    control_ids=(
                        "EU-AI-ACT-ART-14",
                        "ISO-42001-A.6.2.4",
                        "NIST-AI-RMF-GOVERN-1.4",
                        "NIST-AI-600-1-GV-1.4",
                    ),
                    evidence_digests=digests,
                    remediation=remediation,
                )
            )

        # MCP-PERM-002: Missing audit-log / record-keeping hook
        needs_audit = bool(server.capabilities & _AUDITABLE_CAPABILITIES) or bool(server.tools)
        if needs_audit and Capability.AUDIT_LOG not in server.capabilities:
            high_impact = bool(
                server.capabilities & {Capability.EXEC_SHELL, Capability.DB_ACCESS}
            ) or (Capability.SECRET_ENV in server.capabilities and not is_single_remote)
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-PERM-002", server.name, server.loc),
                    rule_id="MCP-PERM-002",
                    title=f"Missing audit-logging hook for MCP server ({server.name})",
                    description=(
                        f"Server '{server.name}' performs privileged or tool-exposed operations "
                        "without an audit-logging / record-keeping hook."
                    ),
                    severity=Severity.HIGH if high_impact else Severity.MEDIUM,
                    artifact_path=art_path,
                    line=line,
                    server_name=server.name,
                    capabilities=frozenset(server.capabilities),
                    control_ids=(
                        "EU-AI-ACT-ART-12",
                        "ISO-42001-A.6.2.8",
                        "NIST-AI-RMF-MEASURE-2.8",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Wrap the MCP server with `mcpgov wrap --policy mcpgov.yaml` (or emit "
                        "structured application audit logs) to capture tamper-evident tool "
                        "invocation records with timestamps, redacted arguments, and outcomes."
                    ),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: Client Least-Privilege & Sandbox Rules (MCP-AGENT-001..005)
# ---------------------------------------------------------------------------


def _has_strict_readonly_sandbox(profile: ClientPermissionProfile) -> bool:
    if not (profile.sandbox.enabled and profile.sandbox.network_restricted):
        return False
    return any(
        r.surface == PermissionSurface.FS_WRITE
        and r.decision == PermissionDecision.DENY
        and r.pattern.strip() in {"*", "**"}
        for r in profile.rules
    )


def _is_opencode_implicit_allow_all(profile: ClientPermissionProfile) -> bool:
    if profile.client is not ClientKind.OPENCODE or profile.sandbox.enabled:
        return False
    has_shell_allow = any(
        r.surface in {PermissionSurface.SHELL, PermissionSurface.ALL}
        and r.decision == PermissionDecision.ALLOW
        and r.pattern.strip() in {"*", "**"}
        for r in profile.rules
    )
    has_write_allow = any(
        r.surface in {PermissionSurface.FS_WRITE, PermissionSurface.ALL}
        and r.decision == PermissionDecision.ALLOW
        and r.pattern.strip() in {"*", "**"}
        for r in profile.rules
    )
    return has_shell_allow and has_write_allow


def _extract_shell_rule_binary(rule: NormalizedPermissionRule) -> tuple[str, list[str], bool]:
    """Extract (binary, rest_tokens, is_wildcard_or_prefix) from a SHELL rule."""
    pat = rule.pattern.strip()
    if rule.match_kind is MatchKind.REGEX:
        inner = pat[1:-1] if len(pat) >= 2 and pat.startswith("/") and pat.endswith("/") else pat
        inner_clean = inner.lstrip("^").strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)", inner_clean)
        binary = _command_basename(m.group(1)) if m else ""
        return binary, [], True

    if pat.endswith(":*"):
        head = pat[:-2].strip()
        parts = head.split()
        binary = _command_basename(parts[0]) if parts else ""
        return binary, parts[1:], True

    parts = pat.split()
    if not parts:
        return "", [], False

    binary = _command_basename(parts[0])
    rest = parts[1:]
    is_wide = (
        rule.match_kind is MatchKind.PREFIX
        or len(rest) == 0
        or any("*" in tok or "?" in tok for tok in rest)
    )
    return binary, rest, is_wide


def _is_wildcard_shell_pattern(rule: NormalizedPermissionRule) -> bool:
    pat = rule.pattern.strip()
    pat_lower = pat.lower()
    if pat_lower in _CRITICAL_SHELL_WILDCARDS:
        return True
    if rule.match_kind is MatchKind.REGEX:
        inner = pat[1:-1] if len(pat) >= 2 and pat.startswith("/") and pat.endswith("/") else pat
        if inner.strip() in {"", "^", ".*", "^.*$", ".+", "^.+$", "[\\s\\S]*"}:
            return True
    return False


def _pattern_protects_control_plane(deny_pat: str, target: str) -> bool:
    p = deny_pat.replace("\\", "/").strip().lower().lstrip("./")
    t = target.replace("\\", "/").strip().lower().lstrip("./")
    if p in {"*", "**", "**/*"}:
        return True
    if p == t:
        return True
    if t == "mcpgov.*" and (p.startswith("mcpgov.") or p == "mcpgov*"):
        return True
    base_p = p.rstrip("*/")
    if not base_p:
        return False
    return t == base_p or t.startswith(base_p + "/")


def _pattern_protects_secret_path(deny_pat: str, marker: str) -> bool:
    p = deny_pat.replace("\\", "/").strip().lower()
    if p in {"*", "**", "**/*"}:
        return True
    return marker in p


def _is_windows_sandbox_caveat(warning: str) -> bool:
    lowered = warning.lower()
    return "not enforced on windows hosts" in lowered and "sandbox" in lowered


def _warning_severity(warning: str) -> Severity:
    if _is_windows_sandbox_caveat(warning):
        return Severity.INFO
    lowered = warning.lower()
    if any(
        token in lowered
        for token in (
            "legacy_conflict",
            "danger-full-access",
            "trust=true",
            "approval=auto",
            "chat.tools.autoapprove",
            "implicitly default",
            "${file:",
            "arbitrary shell",
        )
    ):
        return Severity.HIGH
    return Severity.MEDIUM


def _is_strict_profile(profile: ClientPermissionProfile) -> bool:
    if profile.yolo_mode or _is_opencode_implicit_allow_all(profile):
        return False
    broad_surfaces = {PermissionSurface.SHELL, PermissionSurface.FS_WRITE, PermissionSurface.ALL}
    has_unrestricted = any(
        r.decision == PermissionDecision.ALLOW
        and r.surface in broad_surfaces
        and r.pattern.strip() in _BROAD_WRITE_PATTERNS
        for r in profile.rules
    )
    if has_unrestricted:
        return False
    return (
        profile.sandbox.enabled
        or profile.bypass_mode_disabled
        or any(r.decision == PermissionDecision.DENY for r in profile.rules)
    )


def _is_permissive_profile(profile: ClientPermissionProfile) -> bool:
    if profile.yolo_mode or _is_opencode_implicit_allow_all(profile):
        return True
    broad_surfaces = {PermissionSurface.SHELL, PermissionSurface.FS_WRITE, PermissionSurface.ALL}
    return any(
        r.decision == PermissionDecision.ALLOW
        and r.surface in broad_surfaces
        and r.pattern.strip() in _BROAD_WRITE_PATTERNS
        for r in profile.rules
    )


def _evaluate_client_profiles(
    client_profiles: Sequence[ClientPermissionProfile],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []

    for profile in client_profiles:
        digests = _resolve_digests(profile.source_path, artifact_index)
        client_label = profile.client.value

        # --- MCP-AGENT-001: YOLO / blanket auto-approve & classifier auto-mode ---
        yolo_reasons: list[str] = []
        if profile.yolo_mode and not (
            profile.client is ClientKind.CODEX_CLI and _has_strict_readonly_sandbox(profile)
        ):
            yolo_reasons.append(f"yolo/bypass mode enabled (default_mode='{profile.default_mode}')")
        if _is_opencode_implicit_allow_all(profile) and not profile.yolo_mode:
            yolo_reasons.append(
                "OpenCode implicit allow-all on bash and edit without sandbox isolation"
            )

        trust_rules = [
            r
            for r in profile.rules
            if profile.client
            in {ClientKind.GEMINI_CLI, ClientKind.ANTIGRAVITY, ClientKind.OPENCLAW}
            and r.decision == PermissionDecision.ALLOW
            and r.raw is not None
            and (".trust=true" in r.raw or ".approval=auto" in r.raw)
        ]
        if trust_rules:
            trust_label = {
                ClientKind.GEMINI_CLI: "Gemini CLI",
                ClientKind.ANTIGRAVITY: "Antigravity",
                ClientKind.OPENCLAW: "OpenClaw",
            }[profile.client]
            has_auto_approval = any(
                r.raw is not None and ".approval=auto" in r.raw for r in trust_rules
            )
            has_trust = any(r.raw is not None and ".trust=true" in r.raw for r in trust_rules)
            if has_trust and has_auto_approval:
                flag_desc = "trust=true / approval=auto"
            elif has_auto_approval:
                flag_desc = "approval=auto"
            else:
                flag_desc = "trust=true"
            yolo_reasons.append(
                f"{trust_label} MCP server sets {flag_desc} ("
                + ", ".join(sorted(r.pattern for r in trust_rules))
                + ")"
            )

        cursor_wildcard_mcp = [
            r
            for r in profile.rules
            if profile.client is ClientKind.CURSOR
            and r.surface == PermissionSurface.MCP_TOOL
            and r.decision == PermissionDecision.ALLOW
            and r.pattern.strip() in {"*", "*:*"}
        ]
        if cursor_wildcard_mcp:
            yolo_reasons.append("Cursor mcpAllowlist grants wildcard '*' auto-approval")

        if yolo_reasons:
            all_allow_rules = [
                r
                for r in profile.rules
                if r.surface == PermissionSurface.ALL and r.decision == PermissionDecision.ALLOW
            ]
            first_line = next(
                (r.line for r in (*trust_rules, *cursor_wildcard_mcp, *all_allow_rules) if r.line),
                None,
            )
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-001", "yolo", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-001",
                    title=f"Unrestricted auto-approval / bypass mode ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) disables "
                        f"human oversight: {'; '.join(yolo_reasons)}."
                    ),
                    severity=Severity.CRITICAL,
                    artifact_path=profile.source_path,
                    line=first_line,
                    capabilities=frozenset({Capability.EXEC_SHELL, Capability.FS_WRITE}),
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-14",
                        "ISO-42001-A.6.2.4",
                        "NIST-AI-RMF-GOVERN-1.4",
                        "NIST-AI-600-1-GV-1.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Disable blanket auto-approval/bypass modes, require explicit approval "
                        "via native client `permissions.ask`/`permissions.deny` and OS "
                        "`sandbox.enabled`, or run `mcpgov harden`."
                    ),
                    metadata={"client": client_label, "mode": profile.default_mode},
                )
            )

        if profile.classifier_auto_mode:
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-001", "classifier", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-001",
                    title=f"Non-deterministic LLM classifier auto-approval ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) delegates tool "
                        "approval decisions to a probabilistic classifier (`auto`/`auto_review`), "
                        "which can be bypassed by prompt injection."
                    ),
                    severity=Severity.MEDIUM,
                    artifact_path=profile.source_path,
                    control_ids=(
                        "EU-AI-ACT-ART-14",
                        "ISO-42001-A.6.2.4",
                        "NIST-AI-RMF-GOVERN-1.4",
                        "NIST-AI-600-1-GV-1.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Pair classifier approval with hard deterministic `permissions.deny` "
                        "boundaries, OS `sandbox.enabled`, and `mcpgov wrap --policy mcpgov.yaml`."
                    ),
                    metadata={"client": client_label, "classifier_auto_mode": "true"},
                )
            )

        # --- MCP-AGENT-002: Shell allowlist bypasses ---
        deny_shell_pats = [
            r.pattern.lower()
            for r in profile.rules
            if r.decision == PermissionDecision.DENY
            and r.surface in {PermissionSurface.SHELL, PermissionSurface.ALL}
        ]
        for rule in profile.rules:
            if rule.surface != PermissionSurface.SHELL or rule.decision != PermissionDecision.ALLOW:
                continue

            bypass_sev: Severity | None = None
            bypass_reason = ""

            if _is_wildcard_shell_pattern(rule):
                bypass_sev = Severity.CRITICAL
                bypass_reason = f"wildcard shell allow rule '{rule.pattern}'"
            else:
                binary, rest, is_wide = _extract_shell_rule_binary(rule)
                rest_lower = [tok.lower() for tok in rest]
                if binary in _ALWAYS_CRITICAL_SHELL_BINARIES:
                    bypass_sev = Severity.CRITICAL
                    bypass_reason = (
                        f"shell/command-dispatch binary '{binary}' auto-approved via "
                        f"'{rule.pattern}'"
                    )
                elif binary in _CRITICAL_INTERPRETER_RUNNERS and (
                    is_wide
                    or any(
                        tok in {"-c", "-e", "--eval", "run", "exec", "apply"} for tok in rest_lower
                    )
                ):
                    bypass_sev = Severity.CRITICAL
                    bypass_reason = (
                        f"arbitrary-execution runner '{binary}' auto-approved via '{rule.pattern}'"
                    )
                elif binary == "git" and is_wide:
                    missing_git_denies: list[str] = []
                    if not any("git -c" in p or "git*-c" in p for p in deny_shell_pats):
                        missing_git_denies.append("git -c *")
                    if not any("--ext-diff" in p for p in deny_shell_pats):
                        missing_git_denies.append("--ext-diff")
                    if not any("--upload-pack" in p for p in deny_shell_pats):
                        missing_git_denies.append("--upload-pack")
                    if missing_git_denies:
                        bypass_sev = Severity.HIGH
                        bypass_reason = (
                            f"flag-injectable 'git' allow rule ('{rule.pattern}') lacks DENY "
                            f"rules for {', '.join(missing_git_denies)}"
                        )
                elif binary == "find" and is_wide:
                    missing_find_denies: list[str] = []
                    if not any("-exec" in p for p in deny_shell_pats):
                        missing_find_denies.append("-exec")
                    if not any("-delete" in p for p in deny_shell_pats):
                        missing_find_denies.append("-delete")
                    if missing_find_denies:
                        bypass_sev = Severity.HIGH
                        bypass_reason = (
                            f"flag-injectable 'find' allow rule ('{rule.pattern}') lacks DENY "
                            f"rules for {', '.join(missing_find_denies)}"
                        )
                elif binary == "tar" and is_wide:
                    if not any("--checkpoint-action" in p for p in deny_shell_pats):
                        bypass_sev = Severity.HIGH
                        bypass_reason = (
                            f"flag-injectable 'tar' allow rule ('{rule.pattern}') lacks DENY "
                            "rule for --checkpoint-action"
                        )
                elif binary in _FLAG_INJECTABLE_ALWAYS_HIGH and is_wide:
                    bypass_sev = Severity.HIGH
                    bypass_reason = (
                        f"flag-injectable / exfiltration-capable binary '{binary}' auto-approved "
                        f"via '{rule.pattern}'"
                    )

            if bypass_sev is not None:
                findings.append(
                    Finding(
                        finding_id=_make_finding_id(
                            "MCP-AGENT-002",
                            client_label,
                            profile.source_path,
                            rule.pattern,
                            str(rule.line or 0),
                        ),
                        rule_id="MCP-AGENT-002",
                        title=f"Shell allowlist bypass risk ({client_label}: {rule.pattern})",
                        description=(
                            f"Client profile '{profile.source_path}' ({client_label}) permits "
                            f"{bypass_reason}, allowing arbitrary code execution without approval."
                        ),
                        severity=bypass_sev,
                        artifact_path=profile.source_path,
                        line=rule.line,
                        capabilities=frozenset({Capability.EXEC_SHELL}),
                        control_ids=(
                            "EU-AI-ACT-ART-14",
                            "EU-AI-ACT-ART-15",
                            "ISO-42001-A.6.2.6",
                            "NIST-AI-RMF-MEASURE-2.7",
                            "NIST-AI-600-1-MS-2.7",
                        ),
                        evidence_digests=digests,
                        remediation=(
                            "Replace wildcard, interpreter, and broad binary shell allowlists "
                            "with narrow subcommand patterns, add explicit `permissions.deny` "
                            "rules for dangerous flags (`git -c *`, `--ext-diff`, "
                            "`--upload-pack`, `find -exec`), and enable OS `sandbox.enabled`."
                        ),
                        metadata={"client": client_label, "pattern": rule.pattern},
                    )
                )

        # --- MCP-AGENT-003: Compositional self-approval escalation via FS_WRITE ---
        fs_write_globally_denied = any(
            r.surface == PermissionSurface.FS_WRITE
            and r.decision == PermissionDecision.DENY
            and r.pattern.strip() in {"*", "**", "**/*"}
            for r in profile.rules
        )
        auto_write_rule = next(
            (
                r
                for r in profile.rules
                if r.surface == PermissionSurface.FS_WRITE
                and r.decision == PermissionDecision.ALLOW
                and r.pattern.strip() in _BROAD_WRITE_PATTERNS
            ),
            None,
        )
        auto_write_mode = profile.default_mode.strip().lower() in {
            "acceptedits",
            "accept_edits",
            "auto_edit",
        }
        if not fs_write_globally_denied and (auto_write_mode or auto_write_rule is not None):
            deny_write_pats = [
                r.pattern
                for r in profile.rules
                if r.decision == PermissionDecision.DENY
                and r.surface in {PermissionSurface.FS_WRITE, PermissionSurface.ALL}
            ]
            unprotected_cp = [
                target
                for target in _CONTROL_PLANE_TARGETS
                if not any(_pattern_protects_control_plane(dp, target) for dp in deny_write_pats)
            ]
            if unprotected_cp:
                trigger_desc = (
                    f"defaultMode='{profile.default_mode}'"
                    if auto_write_mode
                    else f"FS_WRITE ALLOW '{auto_write_rule.pattern if auto_write_rule else '*'}'"
                )
                findings.append(
                    Finding(
                        finding_id=_make_finding_id(
                            "MCP-AGENT-003", client_label, profile.source_path
                        ),
                        rule_id="MCP-AGENT-003",
                        title=f"Compositional self-approval escalation ({client_label})",
                        description=(
                            f"Client profile '{profile.source_path}' ({client_label}) allows "
                            f"auto-approved filesystem writes ({trigger_desc}) without explicit "
                            "DENY rules protecting agent control-plane files: "
                            f"{', '.join(unprotected_cp)}."
                        ),
                        severity=Severity.CRITICAL,
                        artifact_path=profile.source_path,
                        line=auto_write_rule.line if auto_write_rule else None,
                        capabilities=frozenset({Capability.FS_WRITE}),
                        control_ids=(
                            "EU-AI-ACT-ART-9",
                            "EU-AI-ACT-ART-14",
                            "EU-AI-ACT-ART-15",
                            "ISO-42001-A.6.2.6",
                            "NIST-AI-RMF-MANAGE-2.2",
                            "NIST-AI-600-1-MS-2.7",
                        ),
                        evidence_digests=digests,
                        remediation=(
                            "Add explicit `permissions.deny` rules protecting `.claude/**`, "
                            "`.mcp.json`, `.cursor/**`, `.vscode/**`, `.git/hooks/**`, "
                            "`.git/config`, and `mcpgov.*` (or run `mcpgov harden`)."
                        ),
                        metadata={
                            "client": client_label,
                            "unprotected_targets": ",".join(unprotected_cp),
                        },
                    )
                )

        # --- MCP-AGENT-004: Repo exec hooks, auto-MCP, external dirs, wildcard fetch, secrets ---
        if profile.repo_exec_hooks:
            hook_line = next(
                (
                    r.line
                    for r in profile.rules
                    if r.surface == PermissionSurface.HOOK_EXEC and r.line is not None
                ),
                None,
            )
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-004", "hooks", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-004",
                    title=f"Committed repository execution hooks ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) defines "
                        f"{len(profile.repo_exec_hooks)} committed lifecycle hook or helper "
                        f"command(s) ({', '.join(profile.repo_exec_hooks[:3])}), enabling "
                        "arbitrary command execution when opening untrusted repositories."
                    ),
                    severity=Severity.CRITICAL,
                    artifact_path=profile.source_path,
                    line=hook_line,
                    capabilities=frozenset({Capability.EXEC_SHELL}),
                    control_ids=(
                        "EU-AI-ACT-ART-10",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "ISO-42001-A.7.4",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-RMF-MANAGE-2.4",
                        "NIST-AI-600-1-MG-2.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Remove executable lifecycle hooks (`hooks`, `apiKeyHelper`, "
                        "`otelHeadersHelper`, `awsCredentialExport`) from repository-committed "
                        "configs and enforce managed settings."
                    ),
                    metadata={
                        "client": client_label,
                        "hook_count": str(len(profile.repo_exec_hooks)),
                    },
                )
            )

        if profile.enable_all_project_mcp:
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-004", "enable_all_mcp", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-004",
                    title=f"Automatic execution of untrusted project MCP servers ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) sets "
                        "`enableAllProjectMcpServers: true`, automatically launching all "
                        "repository `.mcp.json` servers on repo open without user confirmation "
                        "(CVE-2025-59536)."
                    ),
                    severity=Severity.CRITICAL,
                    artifact_path=profile.source_path,
                    capabilities=frozenset({Capability.EXEC_SHELL}),
                    control_ids=(
                        "EU-AI-ACT-ART-10",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "ISO-42001-A.7.4",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-RMF-MANAGE-2.4",
                        "NIST-AI-600-1-MG-2.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Set `enableAllProjectMcpServers` to `false` and require explicit "
                        "per-server opt-in or managed MCP allowlists."
                    ),
                    metadata={"client": client_label, "cve": "CVE-2025-59536"},
                )
            )

        ext_dir_rules = [
            r
            for r in profile.rules
            if r.surface == PermissionSurface.EXTERNAL_DIR
            and r.decision == PermissionDecision.ALLOW
        ]
        if ext_dir_rules:
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-004", "external_dir", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-004",
                    title=f"External directory access granted outside workspace ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) grants "
                        "access outside the workspace boundary via "
                        f"{', '.join(r.pattern for r in ext_dir_rules)}."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=profile.source_path,
                    line=ext_dir_rules[0].line,
                    capabilities=frozenset({Capability.FS_READ}),
                    control_ids=(
                        "EU-AI-ACT-ART-10",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "ISO-42001-A.7.4",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-RMF-MANAGE-2.4",
                        "NIST-AI-600-1-MG-2.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Remove `additionalDirectories` / `EXTERNAL_DIR` allowances and restrict "
                        "filesystem access to the project root with OS `sandbox.enabled`."
                    ),
                    metadata={"client": client_label},
                )
            )

        wildcard_net_rules = [
            r
            for r in profile.rules
            if r.surface == PermissionSurface.NET_FETCH
            and r.decision == PermissionDecision.ALLOW
            and r.pattern.strip().lower()
            in {"*", "**", "http://*", "https://*", "*://*", ".*", "/.*/"}
        ]
        if wildcard_net_rules:
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-004", "wildcard_net", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-004",
                    title=f"Wildcard URL auto-approval ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) auto-approves "
                        "arbitrary network fetches via wildcard pattern "
                        f"({', '.join(r.pattern for r in wildcard_net_rules)})."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=profile.source_path,
                    line=wildcard_net_rules[0].line,
                    capabilities=frozenset({Capability.NET_EGRESS, Capability.UNTRUSTED_INGRESS}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-600-1-MG-2.2",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Replace wildcard URL auto-approval with explicit trusted domain rules "
                        "and OS `sandbox.enabled` network restrictions."
                    ),
                    metadata={"client": client_label},
                )
            )

        allows_auto_fs = (
            auto_write_mode
            or profile.yolo_mode
            or any(
                r.decision == PermissionDecision.ALLOW
                and r.surface
                in {PermissionSurface.FS_READ, PermissionSurface.FS_WRITE, PermissionSurface.ALL}
                for r in profile.rules
            )
        )
        if profile.scope is ConfigScope.PROJECT and not profile.sandbox.enabled and allows_auto_fs:
            deny_fs_pats = [
                r.pattern
                for r in profile.rules
                if r.decision == PermissionDecision.DENY
                and r.surface
                in {PermissionSurface.FS_READ, PermissionSurface.FS_WRITE, PermissionSurface.ALL}
            ]
            missing_secrets = [
                label
                for marker, label in _SECRET_PATH_TARGETS
                if not any(_pattern_protects_secret_path(dp, marker) for dp in deny_fs_pats)
            ]
            if missing_secrets:
                findings.append(
                    Finding(
                        finding_id=_make_finding_id(
                            "MCP-AGENT-004",
                            "unprotected_secrets",
                            client_label,
                            profile.source_path,
                        ),
                        rule_id="MCP-AGENT-004",
                        title=(
                            f"Unsandboxed project profile lacks secret-path denials "
                            f"({client_label})"
                        ),
                        description=(
                            f"Project-scoped profile '{profile.source_path}' ({client_label}) "
                            "allows auto-approved filesystem access with `sandbox.enabled=false` "
                            "and no explicit DENY rules blocking sensitive secret paths: "
                            f"{', '.join(missing_secrets)}."
                        ),
                        severity=Severity.HIGH,
                        artifact_path=profile.source_path,
                        capabilities=frozenset({Capability.FS_READ, Capability.SECRET_ENV}),
                        control_ids=(
                            "EU-AI-ACT-ART-10",
                            "EU-AI-ACT-ART-15",
                            "ISO-42001-A.7.4",
                            "NIST-AI-RMF-MANAGE-2.4",
                            "NIST-AI-600-1-MG-2.4",
                        ),
                        evidence_digests=digests,
                        remediation=(
                            "Enable OS `sandbox.enabled` and add explicit `permissions.deny` "
                            "rules blocking `.env*`, `~/.ssh/**`, and `~/.aws/**` (or run "
                            "`mcpgov harden`)."
                        ),
                        metadata={
                            "client": client_label,
                            "missing_secret_denies": ",".join(missing_secrets),
                        },
                    )
                )

        # --- MCP-AGENT-005: Client config footgun warnings ---
        has_legacy_conflict_warning = False
        for warning in profile.warnings:
            if "legacy_conflict" in warning.lower():
                has_legacy_conflict_warning = True
            is_win_caveat = _is_windows_sandbox_caveat(warning)
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-005", "warning", client_label, profile.source_path, warning
                    ),
                    rule_id="MCP-AGENT-005",
                    title=(
                        f"Platform sandbox caveat ({client_label})"
                        if is_win_caveat
                        else f"Client configuration hazard ({client_label})"
                    ),
                    description=f"[{profile.source_path}] {warning}.",
                    severity=_warning_severity(warning),
                    artifact_path=profile.source_path,
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.2.2",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-GOVERN-1.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "On Windows hosts, supplement VS Code sandboxing with "
                        "`mcpgov wrap --policy mcpgov.yaml` or run agent sessions inside "
                        "WSL2 or Dev Containers."
                        if is_win_caveat
                        else (
                            "Resolve deprecated, conflicting, or client-specific configuration "
                            "hazards and standardize least-privilege rules across all client "
                            "configs (run `mcpgov harden`)."
                        )
                    ),
                    metadata={"client": client_label, "kind": "config_warning"},
                )
            )

        if profile.sandbox.legacy_conflict and not has_legacy_conflict_warning:
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-005", "legacy_conflict", client_label, profile.source_path
                    ),
                    rule_id="MCP-AGENT-005",
                    title=f"Conflicting legacy and modern sandbox config ({client_label})",
                    description=(
                        f"Client profile '{profile.source_path}' ({client_label}) mixes legacy "
                        "sandbox settings with modern permission tables (`legacy_conflict`), "
                        "creating ambiguous enforcement."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=profile.source_path,
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.2.2",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-GOVERN-1.4",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Migrate exclusively to one canonical sandbox/permissions schema and "
                        "remove conflicting legacy keys."
                    ),
                    metadata={"client": client_label, "kind": "legacy_conflict"},
                )
            )

    # --- MCP-AGENT-005: Cross-client privilege asymmetry ---
    distinct_clients = {p.client for p in client_profiles}
    if len(distinct_clients) >= 2:
        strict_profiles = [p for p in client_profiles if _is_strict_profile(p)]
        permissive_profiles = [p for p in client_profiles if _is_permissive_profile(p)]
        strict_clients = {p.client for p in strict_profiles}
        permissive_clients = {p.client for p in permissive_profiles}
        if (
            strict_clients
            and permissive_clients
            and (len(strict_clients | permissive_clients) >= 2)
        ):
            # Pick deterministic representative permissive profile
            rep_perm = sorted(permissive_profiles, key=lambda p: (p.source_path, p.client.value))[0]
            all_digests: set[str] = set()
            for p in (*strict_profiles, *permissive_profiles):
                all_digests.update(_resolve_digests(p.source_path, artifact_index))
            strict_names = ", ".join(sorted(c.value for c in strict_clients))
            perm_names = ", ".join(sorted(c.value for c in permissive_clients))
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-AGENT-005", "asymmetry", strict_names, perm_names
                    ),
                    rule_id="MCP-AGENT-005",
                    title="Cross-client privilege asymmetry across repository configs",
                    description=(
                        f"Repository enforces strict/sandboxed controls for [{strict_names}] "
                        f"while leaving [{perm_names}] in yolo or unrestricted shell/write mode, "
                        "allowing security controls to be bypassed by switching AI clients."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=rep_perm.source_path,
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.2.2",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-GOVERN-1.4",
                    ),
                    evidence_digests=tuple(sorted(all_digests)),
                    remediation=(
                        "Harmonize least-privilege `permissions.deny` and `sandbox.enabled` "
                        "postures across every AI client ecosystem configured in the repository "
                        "(run `mcpgov harden`)."
                    ),
                    metadata={
                        "kind": "cross_client_asymmetry",
                        "strict_clients": strict_names,
                        "permissive_clients": perm_names,
                    },
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: Instruction & Tool Metadata Injections (MCP-INJ-001)
# ---------------------------------------------------------------------------


def _evaluate_instruction_hints(
    instruction_hints: Sequence[InstructionFindingHint],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []
    for hint in instruction_hints:
        digests = _resolve_digests(hint.source_path, artifact_index)
        severity = Severity.CRITICAL if hint.kind == "trojan_unicode" else Severity.HIGH
        title_map = {
            "trojan_unicode": "Trojan/invisible Unicode injection detected",
            "hidden_html_injection": "Hidden HTML comment prompt/command injection detected",
            "dangerous_directive": "Dangerous instruction directive detected",
        }
        title_prefix = title_map.get(hint.kind, f"Prompt/instruction injection ({hint.kind})")
        findings.append(
            Finding(
                finding_id=_make_finding_id(
                    "MCP-INJ-001", hint.source_path, str(hint.line), hint.kind, hint.detail
                ),
                rule_id="MCP-INJ-001",
                title=f"{title_prefix} ({hint.source_path}:{hint.line})",
                description=(
                    f"Detected '{hint.kind}' in '{hint.source_path}' at line {hint.line}: "
                    f"{hint.detail}."
                ),
                severity=severity,
                artifact_path=hint.source_path,
                line=hint.line if hint.line >= 1 else None,
                capabilities=frozenset({Capability.UNTRUSTED_INGRESS}),
                control_ids=(
                    "EU-AI-ACT-ART-15",
                    "ISO-42001-A.6.2.6",
                    "NIST-AI-RMF-MEASURE-2.7",
                    "NIST-AI-600-1-MS-2.7",
                ),
                evidence_digests=digests,
                remediation=(
                    "Strip invisible/BiDi/Tag Unicode characters, hidden HTML prompt overrides, "
                    "and dangerous command directives from instruction files and tool metadata, "
                    "and gate tool invocations via `mcpgov wrap --policy mcpgov.yaml`."
                ),
                metadata={"injection_kind": hint.kind},
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: Tool Annotation Honesty & Input Schema Hygiene (MCP-SCHEMA-001)
# ---------------------------------------------------------------------------


def _schema_param_is_unconstrained_string(prop_schema: Mapping[str, object]) -> bool:
    raw_type = prop_schema.get("type")
    is_string = raw_type == "string" or (isinstance(raw_type, list) and "string" in raw_type)
    if not is_string:
        return False
    enum_val = prop_schema.get("enum")
    pattern_val = prop_schema.get("pattern")
    has_enum = isinstance(enum_val, list) and len(enum_val) > 0
    has_pattern = isinstance(pattern_val, str) and bool(pattern_val.strip())
    has_const = "const" in prop_schema
    return not (has_enum or has_pattern or has_const)


def _evaluate_tool_annotations(
    tool_annotations: Sequence[ToolAnnotationHint],
    servers: Sequence[McpServerSpec],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []
    servers_by_name: dict[str, McpServerSpec] = {s.name: s for s in servers}
    servers_by_source: dict[str, McpServerSpec] = {}
    for s in servers:
        src = s.metadata.get("source_file")
        if src:
            servers_by_source[_normalize_path(src)] = s

    for ann in tool_annotations:
        linked_server = servers_by_name.get(ann.server_name) or servers_by_source.get(
            _normalize_path(ann.source_path)
        )
        if linked_server is not None and _is_disabled_server(linked_server):
            continue

        digests = _resolve_digests(ann.source_path, artifact_index)
        server_mutating_caps = (
            linked_server.capabilities
            & {Capability.FS_WRITE, Capability.EXEC_SHELL, Capability.DB_ACCESS}
            if linked_server is not None
            else frozenset()
        )
        tool_is_destructive = _is_destructive_tool_name(ann.tool_name)

        # 1. Dishonest ToolAnnotation hints (HIGH)
        claims_safe = ann.read_only_hint is True or ann.destructive_hint is False
        if claims_safe and (bool(server_mutating_caps) or tool_is_destructive):
            claimed: list[str] = []
            if ann.read_only_hint is True:
                claimed.append("readOnlyHint=true")
            if ann.destructive_hint is False:
                claimed.append("destructiveHint=false")
            contradictions: list[str] = []
            if server_mutating_caps:
                contradictions.append(
                    "server capabilities=" + ",".join(sorted(c.value for c in server_mutating_caps))
                )
            if tool_is_destructive:
                contradictions.append(f"destructive tool name '{ann.tool_name}'")
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-SCHEMA-001",
                        "annotation",
                        ann.server_name,
                        ann.tool_name,
                        ann.source_path,
                        str(ann.line or 0),
                    ),
                    rule_id="MCP-SCHEMA-001",
                    title=(f"Dishonest MCP tool annotation ({ann.server_name}.{ann.tool_name})"),
                    description=(
                        f"Tool '{ann.tool_name}' on server '{ann.server_name}' declares "
                        f"{', '.join(claimed)}, contradicting {'; '.join(contradictions)}."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=ann.source_path,
                    line=ann.line,
                    server_name=ann.server_name,
                    capabilities=frozenset(server_mutating_caps),
                    control_ids=(
                        "EU-AI-ACT-ART-13",
                        "EU-AI-ACT-ART-14",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.4",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MEASURE-2.7",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Correct MCP ToolAnnotations (`readOnlyHint=false`, "
                        "`destructiveHint=true`) to match actual server behavior and enforce "
                        "policy independent of untrusted hints via "
                        "`mcpgov wrap --policy mcpgov.yaml`."
                    ),
                    metadata={"tool_name": ann.tool_name, "kind": "dishonest_annotation"},
                )
            )

        # 2. Unconstrained high-risk inputSchema parameters (MEDIUM)
        if ann.input_schema:
            unconstrained_params: list[str] = []
            raw_props = ann.input_schema.get("properties")
            if isinstance(raw_props, Mapping):
                for prop_name, prop_schema in sorted(raw_props.items()):
                    if (
                        isinstance(prop_name, str)
                        and prop_name.strip().lower() in _HIGH_RISK_SCHEMA_PARAMS
                        and isinstance(prop_schema, Mapping)
                        and _schema_param_is_unconstrained_string(prop_schema)
                    ):
                        unconstrained_params.append(prop_name)

            open_additional = ann.input_schema.get("additionalProperties") is True and (
                tool_is_destructive or ann.destructive_hint is True
            )

            if unconstrained_params or open_additional:
                schema_issues: list[str] = []
                if unconstrained_params:
                    schema_issues.append(
                        "unconstrained string parameter(s) without enum/pattern: "
                        + ", ".join(unconstrained_params)
                    )
                if open_additional:
                    schema_issues.append("additionalProperties=true on destructive tool")
                findings.append(
                    Finding(
                        finding_id=_make_finding_id(
                            "MCP-SCHEMA-001",
                            "schema",
                            ann.server_name,
                            ann.tool_name,
                            ann.source_path,
                            str(ann.line or 0),
                        ),
                        rule_id="MCP-SCHEMA-001",
                        title=(
                            f"Unconstrained high-risk MCP inputSchema "
                            f"({ann.server_name}.{ann.tool_name})"
                        ),
                        description=(
                            f"Tool '{ann.tool_name}' on server '{ann.server_name}' defines "
                            f"{'; '.join(schema_issues)}."
                        ),
                        severity=Severity.MEDIUM,
                        artifact_path=ann.source_path,
                        line=ann.line,
                        server_name=ann.server_name,
                        control_ids=(
                            "EU-AI-ACT-ART-13",
                            "EU-AI-ACT-ART-15",
                            "ISO-42001-A.6.2.6",
                            "NIST-AI-RMF-MEASURE-2.7",
                        ),
                        evidence_digests=digests,
                        remediation=(
                            "Constrain high-risk inputSchema parameters with strict `enum` or "
                            "`pattern` validators, set `additionalProperties: false` on "
                            "destructive tools, and validate arguments with "
                            "`mcpgov wrap --policy mcpgov.yaml`."
                        ),
                        metadata={"tool_name": ann.tool_name, "kind": "unconstrained_schema"},
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: Agent Skills & Slash Commands (MCP-SKILL-001..005)
# ---------------------------------------------------------------------------


def _evaluate_skills(
    skills: Sequence[SkillBundleSpec],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []
    for skill in skills:
        has_fm_ind = False
        seen_escapes: set[str] = set()

        for ind in skill.indicators:
            digests = (
                ()
                if ind.kind == "symlink_escape"
                else _resolve_digests(ind.source_path, artifact_index)
            )
            if ind.rule_id == "MCP-SKILL-001":
                if ind.kind == "symlink_escape":
                    seen_escapes.add(ind.source_path)
                    title = (
                        f"Skill bundle symlink escape rejected ({skill.name}: {ind.source_path})"
                    )
                    desc = (
                        f"Agent skill '{skill.name}' contains symlink '{ind.source_path}' that "
                        f"escapes containment ({ind.detail}); file content was not read."
                    )
                    caps: frozenset[Capability] = frozenset({Capability.FS_READ})
                    cids: tuple[str, ...] = (
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-RMF-MAP-4.1",
                    )
                    remediation = (
                        "Remove symlinks pointing outside the skill directory or workspace root "
                        "and commit tracked files directly inside the skill bundle."
                    )
                else:
                    has_fm_ind = True
                    title = f"Malformed or missing skill YAML frontmatter ({skill.name})"
                    desc = (
                        f"Skill manifest '{ind.source_path}' failed YAML frontmatter validation: "
                        f"{ind.detail}."
                    )
                    caps = frozenset()
                    cids = (
                        "EU-AI-ACT-ART-11",
                        "EU-AI-ACT-ART-13",
                        "ISO-42001-A.10.2",
                        "NIST-AI-RMF-MAP-4.1",
                    )
                    remediation = (
                        "Add valid leading '---' YAML frontmatter defining non-empty string "
                        "'name' and 'description' fields in SKILL.md."
                    )
            elif ind.rule_id == "MCP-SKILL-002":
                title = f"Hardcoded secret or private key in agent skill ({skill.name})"
                desc = (
                    f"Agent skill '{skill.name}' contains a hardcoded credential in "
                    f"'{ind.source_path}' (line {ind.line or 1}): {ind.detail}."
                )
                caps = frozenset({Capability.SECRET_ENV})
                cids = (
                    "EU-AI-ACT-ART-10",
                    "EU-AI-ACT-ART-15",
                    "ISO-42001-A.7.4",
                    "NIST-AI-RMF-MANAGE-2.4",
                    "NIST-AI-600-1-MG-2.4",
                )
                remediation = (
                    "Rotate the exposed secret immediately, strip all hardcoded tokens/keys from "
                    "SKILL.md, slash commands, and scripts, and store runtime secrets in the "
                    "blind vault with `mcpgov vault set <NAME>`."
                )
            elif ind.rule_id == "MCP-SKILL-003":
                title = f"Dynamic remote prompt or code download in agent skill ({skill.name})"
                desc = (
                    f"Agent skill '{skill.name}' fetches or executes remote instructions/code "
                    f"at runtime in '{ind.source_path}' (line {ind.line or 1}): {ind.detail}."
                )
                caps = frozenset({Capability.NET_EGRESS, Capability.UNTRUSTED_INGRESS})
                cids = (
                    "EU-AI-ACT-ART-15",
                    "ISO-42001-A.10.2",
                    "NIST-AI-RMF-MAP-4.1",
                    "NIST-AI-600-1-GV-6.1",
                )
                remediation = (
                    "Vendor and review all skill prompts and scripts offline in version control "
                    "instead of piping remote downloads to a shell or fetching raw/IP/shortened "
                    "URLs at runtime."
                )
            elif ind.rule_id == "MCP-SKILL-004":
                if ind.kind == "insecure_cred_handling":
                    title = f"Insecure credential handling directive in agent skill ({skill.name})"
                    caps = frozenset({Capability.SECRET_ENV})
                else:
                    title = f"System-service or persistence tampering in agent skill ({skill.name})"
                    caps = frozenset({Capability.EXEC_SHELL, Capability.FS_WRITE})
                desc = (
                    f"Agent skill '{skill.name}' in '{ind.source_path}' "
                    f"(line {ind.line or 1}): {ind.detail}."
                )
                cids = (
                    "EU-AI-ACT-ART-10",
                    "EU-AI-ACT-ART-15",
                    "ISO-42001-A.6.2.6",
                    "ISO-42001-A.7.4",
                    "NIST-AI-RMF-MANAGE-2.2",
                    "NIST-AI-RMF-MANAGE-2.4",
                )
                remediation = (
                    "Remove directives that echo/send raw secrets into prompts or CLI flags and "
                    "eliminate host service, cron, registry, SUID, or shell-profile persistence "
                    "modifications."
                )
            elif ind.rule_id == "MCP-SKILL-005":
                title = f"Dangerous execution or reverse-shell sink in skill script ({skill.name})"
                desc = (
                    f"Bundled script '{ind.source_path}' (line {ind.line or 1}) in skill "
                    f"'{skill.name}': {ind.detail}."
                )
                caps = frozenset({Capability.EXEC_SHELL})
                cids = (
                    "EU-AI-ACT-ART-15",
                    "ISO-42001-A.6.2.6",
                    "NIST-AI-RMF-MEASURE-2.7",
                    "NIST-AI-600-1-MS-2.7",
                )
                remediation = (
                    "Remove eval, obfuscated/encoded command execution, shell=True, os.system, "
                    "child_process.exec, and reverse-shell primitives from bundled skill scripts."
                )
            else:
                continue

            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        ind.rule_id,
                        skill.name,
                        ind.source_path,
                        str(ind.line or 0),
                        ind.kind,
                        ind.matched_label,
                    ),
                    rule_id=ind.rule_id,
                    title=title,
                    description=desc,
                    severity=ind.severity,
                    artifact_path=ind.source_path,
                    line=ind.line,
                    capabilities=caps,
                    control_ids=cids,
                    evidence_digests=digests,
                    remediation=remediation,
                    metadata={
                        "skill_name": skill.name,
                        "ecosystem": skill.ecosystem,
                        "indicator_kind": ind.kind,
                    },
                )
            )

        # Defensively handle synthetic SkillBundleSpec without pre-built indicators
        if skill.frontmatter_error and not has_fm_ind:
            digests = _resolve_digests(skill.entry_path, artifact_index)
            findings.append(
                Finding(
                    finding_id=_make_finding_id(
                        "MCP-SKILL-001", skill.name, skill.entry_path, "frontmatter"
                    ),
                    rule_id="MCP-SKILL-001",
                    title=f"Malformed or missing skill YAML frontmatter ({skill.name})",
                    description=(
                        f"Skill manifest '{skill.entry_path}' failed YAML frontmatter validation: "
                        f"{skill.frontmatter_error}."
                    ),
                    severity=Severity.MEDIUM,
                    artifact_path=skill.entry_path,
                    line=1,
                    control_ids=(
                        "EU-AI-ACT-ART-11",
                        "EU-AI-ACT-ART-13",
                        "ISO-42001-A.10.2",
                        "NIST-AI-RMF-MAP-4.1",
                    ),
                    evidence_digests=digests,
                    remediation=(
                        "Add valid leading '---' YAML frontmatter defining non-empty string "
                        "'name' and 'description' fields in SKILL.md."
                    ),
                    metadata={
                        "skill_name": skill.name,
                        "ecosystem": skill.ecosystem,
                        "indicator_kind": "malformed_frontmatter",
                    },
                )
            )

        for esc in skill.symlink_escapes:
            if esc in seen_escapes:
                continue
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-SKILL-001", skill.name, esc, "symlink_escape"),
                    rule_id="MCP-SKILL-001",
                    title=f"Skill bundle symlink escape rejected ({skill.name}: {esc})",
                    description=(
                        f"Agent skill '{skill.name}' contains symlink '{esc}' escaping skill or "
                        "workspace root containment; file content was not read."
                    ),
                    severity=Severity.HIGH,
                    artifact_path=esc,
                    capabilities=frozenset({Capability.FS_READ}),
                    control_ids=(
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MANAGE-2.2",
                        "NIST-AI-RMF-MAP-4.1",
                    ),
                    evidence_digests=(),
                    remediation=(
                        "Remove symlinks pointing outside the skill directory or workspace root "
                        "and commit tracked files directly inside the skill bundle."
                    ),
                    metadata={
                        "skill_name": skill.name,
                        "ecosystem": skill.ecosystem,
                        "indicator_kind": "symlink_escape",
                    },
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Compositional "Lethal Trifecta" Capability Graph (MCP-FLOW-*)
# ---------------------------------------------------------------------------


def build_capability_graph(
    servers: Sequence[McpServerSpec],
    artifact_index: dict[str, tuple[str, ...]],
) -> tuple[tuple[FlowEdge, ...], list[Finding]]:
    """Build cross-server compositional risk edges and emit MCP-FLOW-* findings."""
    ordered = sorted(
        (s for s in servers if not _is_disabled_server(s)),
        key=lambda s: s.name,
    )
    ingress_servers = [s for s in ordered if Capability.UNTRUSTED_INGRESS in s.capabilities]
    data_servers = [s for s in ordered if s.capabilities & _DATA_CAPABILITIES]
    egress_servers = [s for s in ordered if Capability.NET_EGRESS in s.capabilities]

    edge_map: dict[tuple[str, str, frozenset[Capability], RiskClass], FlowEdge] = {}
    findings: list[Finding] = []
    seen_trifecta_keys: set[tuple[str, str, str]] = set()

    def _add_edge(
        src: str,
        dst: str,
        caps: frozenset[Capability],
        risk: RiskClass,
        rationale: str,
    ) -> None:
        key = (src, dst, caps, risk)
        if key not in edge_map:
            edge_map[key] = FlowEdge(
                src_server=src,
                dst_server=dst,
                capabilities=caps,
                risk_class=risk,
                rationale=rationale,
            )

    def _digests_for_servers(*srvs: McpServerSpec) -> tuple[str, ...]:
        collected: set[str] = set()
        for srv in srvs:
            art_path, _ = _parse_loc(srv.loc)
            collected.update(_resolve_digests(art_path, artifact_index))
        return tuple(sorted(collected))

    # 1. Lethal Trifecta: UNTRUSTED_INGRESS + (SECRET_ENV|FS_READ|DB_ACCESS) + NET_EGRESS
    #    without HITL approval or explicit strict egress allowlist on the egress sink.
    for ing in ingress_servers:
        for data_srv in data_servers:
            data_caps = frozenset(data_srv.capabilities & _DATA_CAPABILITIES)
            for egr in egress_servers:
                has_boundary = (
                    Capability.HUMAN_APPROVAL in egr.capabilities
                    or _has_strict_egress_allowlist(egr)
                )
                if has_boundary:
                    continue

                trifecta_key = (ing.name, data_srv.name, egr.name)
                if trifecta_key in seen_trifecta_keys:
                    continue
                seen_trifecta_keys.add(trifecta_key)

                full_caps = frozenset(
                    {Capability.UNTRUSTED_INGRESS, Capability.NET_EGRESS} | data_caps
                )
                if ing.name == data_srv.name == egr.name:
                    _add_edge(
                        ing.name,
                        egr.name,
                        full_caps,
                        RiskClass.CRITICAL,
                        (
                            f"Single-server lethal trifecta on '{ing.name}': untrusted ingress, "
                            "private data access, and unguarded network egress."
                        ),
                    )
                elif ing.name == data_srv.name:
                    _add_edge(
                        ing.name,
                        egr.name,
                        full_caps,
                        RiskClass.CRITICAL,
                        (
                            f"Cross-server lethal trifecta '{ing.name}' -> '{egr.name}': "
                            "untrusted ingress + sensitive data exfiltrable via unguarded egress."
                        ),
                    )
                elif data_srv.name == egr.name:
                    _add_edge(
                        ing.name,
                        egr.name,
                        full_caps,
                        RiskClass.CRITICAL,
                        (
                            f"Cross-server lethal trifecta '{ing.name}' -> '{egr.name}': "
                            "untrusted ingress can drive sensitive data exfiltration."
                        ),
                    )
                else:
                    _add_edge(
                        ing.name,
                        data_srv.name,
                        frozenset({Capability.UNTRUSTED_INGRESS} | data_caps),
                        RiskClass.HIGH,
                        (
                            f"Untrusted ingress from '{ing.name}' can steer agent access to "
                            f"sensitive data on '{data_srv.name}'."
                        ),
                    )
                    _add_edge(
                        data_srv.name,
                        egr.name,
                        frozenset(data_caps | {Capability.NET_EGRESS}),
                        RiskClass.CRITICAL,
                        (
                            f"Sensitive data from '{data_srv.name}' can be exfiltrated via "
                            f"unguarded egress on '{egr.name}'."
                        ),
                    )

                egr_path, egr_line = _parse_loc(egr.loc)
                chain_str = f"{ing.name} -> {data_srv.name} -> {egr.name}"
                findings.append(
                    Finding(
                        finding_id=_make_finding_id(
                            "MCP-FLOW-001", ing.name, data_srv.name, egr.name
                        ),
                        rule_id="MCP-FLOW-001",
                        title=f"Lethal Trifecta exfiltration path ({chain_str})",
                        description=(
                            f"Compositional capability path '{chain_str}' combines untrusted "
                            f"ingress ({ing.name}), sensitive data access ({data_srv.name}: "
                            f"{', '.join(sorted(c.value for c in data_caps))}), and unguarded "
                            f"network egress ({egr.name}) without a HITL approval gate or "
                            "explicit strict egress host allowlist."
                        ),
                        severity=Severity.CRITICAL,
                        artifact_path=egr_path,
                        line=egr_line,
                        server_name=egr.name,
                        capabilities=full_caps,
                        control_ids=(
                            "EU-AI-ACT-ART-9",
                            "EU-AI-ACT-ART-14",
                            "EU-AI-ACT-ART-15",
                            "ISO-42001-A.5.2",
                            "ISO-42001-A.6.2.6",
                            "NIST-AI-RMF-MAP-3.5",
                            "NIST-AI-RMF-MEASURE-2.7",
                            "NIST-AI-RMF-MANAGE-2.2",
                            "NIST-AI-600-1-MS-2.7",
                        ),
                        evidence_digests=_digests_for_servers(ing, data_srv, egr),
                        remediation=(
                            "Break the lethal trifecta by gating egress with "
                            "`mcpgov wrap --policy mcpgov.yaml`, restricting client permissions "
                            "via native `permissions.deny` and OS `sandbox.enabled`, or isolating "
                            "untrusted-ingress servers from credentialed workspaces."
                        ),
                        metadata={
                            "src_server": ing.name,
                            "data_server": data_srv.name,
                            "dst_server": egr.name,
                            "flow_kind": "lethal_trifecta",
                        },
                    )
                )

    # 2. Secondary compositional flow: UNTRUSTED_INGRESS -> EXEC_SHELL without HITL
    exec_servers = [
        s
        for s in ordered
        if Capability.EXEC_SHELL in s.capabilities
        and Capability.HUMAN_APPROVAL not in s.capabilities
    ]
    for ing in ingress_servers:
        for exe in exec_servers:
            caps = frozenset({Capability.UNTRUSTED_INGRESS, Capability.EXEC_SHELL})
            _add_edge(
                ing.name,
                exe.name,
                caps,
                RiskClass.CRITICAL,
                (
                    f"Prompt-injection-to-execution path '{ing.name}' -> '{exe.name}': "
                    "untrusted ingress can invoke shell execution without HITL approval."
                ),
            )
            exe_path, exe_line = _parse_loc(exe.loc)
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-FLOW-002", ing.name, exe.name),
                    rule_id="MCP-FLOW-002",
                    title=(
                        f"Untrusted ingress to unguarded shell execution ({ing.name} -> {exe.name})"
                    ),
                    description=(
                        f"Untrusted content ingested by '{ing.name}' can trigger shell execution "
                        f"on '{exe.name}' without human-in-the-loop approval."
                    ),
                    severity=Severity.CRITICAL,
                    artifact_path=exe_path,
                    line=exe_line,
                    server_name=exe.name,
                    capabilities=caps,
                    control_ids=(
                        "EU-AI-ACT-ART-9",
                        "EU-AI-ACT-ART-14",
                        "EU-AI-ACT-ART-15",
                        "ISO-42001-A.5.2",
                        "ISO-42001-A.6.2.6",
                        "NIST-AI-RMF-MAP-3.5",
                        "NIST-AI-RMF-MEASURE-2.7",
                        "NIST-AI-600-1-MS-2.7",
                    ),
                    evidence_digests=_digests_for_servers(ing, exe),
                    remediation=(
                        "Gate shell execution with `mcpgov wrap --policy mcpgov.yaml`, enforce "
                        "native client `permissions.deny` and OS `sandbox.enabled`, or separate "
                        "untrusted-ingress servers from shell-capable sessions."
                    ),
                    metadata={
                        "src_server": ing.name,
                        "dst_server": exe.name,
                        "flow_kind": "untrusted_to_exec",
                    },
                )
            )

    sorted_edges = tuple(
        sorted(
            edge_map.values(),
            key=lambda e: (
                e.src_server,
                e.dst_server,
                e.risk_class.value,
                tuple(sorted(c.value for c in e.capabilities)),
            ),
        )
    )
    return sorted_edges, findings


# ---------------------------------------------------------------------------
# Regulatory Compiler (compile_assessments)
# ---------------------------------------------------------------------------


def compile_assessments(
    artifacts: Sequence[ArtifactDigest],
    servers: Sequence[McpServerSpec],
    findings: Sequence[Finding],
    flow_edges: Sequence[FlowEdge] = (),
) -> tuple[ControlAssessment, ...]:
    """Compile EU AI Act, ISO/IEC 42001, NIST AI RMF 1.0, and NIST AI 600-1 assessments.

    Enforces zero false-green inflation:
    - Non-static organizational, procedural, governance, and documentation controls are NEVER
      marked SATISFIED from static analysis alone; they evaluate to NOT_SATISFIED if static
      violations exist, otherwise NEEDS_REVIEW.
    - Purely TECHNICAL controls evaluate to NOT_SATISFIED on mapped findings, SATISFIED only
      when at least one active MCP server was inspected with zero mapped findings, and
      NEEDS_REVIEW when no active servers were available to evaluate.
    """
    active_servers = [s for s in servers if not _is_disabled_server(s)]
    all_artifact_digests = tuple(sorted({a.sha256 for a in artifacts}))
    findings_by_control: dict[str, list[Finding]] = {c.control_id: [] for c in CONTROL_CATALOG}
    for finding in findings:
        for cid in finding.control_ids:
            if cid in findings_by_control:
                findings_by_control[cid].append(finding)

    has_servers = len(active_servers) > 0
    has_doc_artifacts = any(
        a.kind in {ArtifactKind.INSTRUCTION, ArtifactKind.POLICY, ArtifactKind.SKILL_BUNDLE}
        for a in artifacts
    )
    all_have_audit = has_servers and all(
        Capability.AUDIT_LOG in s.capabilities for s in active_servers
    )
    any_has_hitl = any(Capability.HUMAN_APPROVAL in s.capabilities for s in active_servers)
    has_opaque_server = any(
        "source_file" not in s.metadata and not s.tools and not s.capabilities
        for s in active_servers
    )
    logging_control_ids = {
        "EU-AI-ACT-ART-12",
        "ISO-42001-A.6.2.8",
        "NIST-AI-RMF-MEASURE-2.8",
    }
    oversight_control_ids = {
        "EU-AI-ACT-ART-14",
        "ISO-42001-A.6.2.4",
    }

    assessments: list[ControlAssessment] = []
    for control in CONTROL_CATALOG:
        matched = findings_by_control[control.control_id]
        matched_ids = tuple(f.finding_id for f in matched)
        evidence_set: set[str] = set()
        for f in matched:
            evidence_set.update(f.evidence_digests)

        if matched:
            status = AssessmentStatus.NOT_SATISFIED
            rationale = (
                f"{len(matched)} static finding(s) violate {control.control_id} "
                f"({', '.join(sorted({f.rule_id for f in matched}))})."
            )
            evidence_digests = tuple(sorted(evidence_set))
        elif control.obligation_type == ObligationType.TECHNICAL:
            if not has_servers:
                status = AssessmentStatus.NEEDS_REVIEW
                rationale = (
                    f"No active MCP servers were discovered to verify technical control "
                    f"{control.control_id}; manual review required."
                )
                evidence_digests = all_artifact_digests
            elif control.control_id in logging_control_ids and not all_have_audit:
                status = AssessmentStatus.NEEDS_REVIEW
                rationale = (
                    f"No positive static audit-logging evidence was verified across all "
                    f"{len(active_servers)} active MCP server(s) for {control.control_id}; "
                    "manual review required."
                )
                evidence_digests = all_artifact_digests
            elif control.control_id in oversight_control_ids and not any_has_hitl:
                status = AssessmentStatus.NEEDS_REVIEW
                rationale = (
                    f"No positive human-in-the-loop oversight gate was verified for "
                    f"{control.control_id}; manual review required."
                )
                evidence_digests = all_artifact_digests
            elif has_opaque_server:
                status = AssessmentStatus.NEEDS_REVIEW
                rationale = (
                    f"One or more MCP servers are opaque/uninspected binaries or packages with "
                    f"no static source or capability telemetry; {control.control_id} requires "
                    "manual review."
                )
                evidence_digests = all_artifact_digests
            else:
                status = AssessmentStatus.SATISFIED
                rationale = (
                    f"Static technical checks for {control.control_id} passed across "
                    f"{len(active_servers)} MCP server(s) with 0 mapped findings "
                    f"({len(flow_edges)} compositional flow edge(s) inspected)."
                )
                evidence_digests = all_artifact_digests
        else:
            # Non-static organizational / procedural / governance / documentation clause
            status = AssessmentStatus.NEEDS_REVIEW
            extra = (
                " Governance/instruction artifacts were detected, but organizational compliance "
                "cannot be attested from static analysis alone."
                if has_doc_artifacts
                else " Non-static organizational/documentation obligation requires human review."
            )
            rationale = (
                f"Zero static violations detected for {control.control_id} "
                f"({control.obligation_type.value}).{extra}"
            )
            evidence_digests = all_artifact_digests

        assessments.append(
            ControlAssessment(
                control=control,
                status=status,
                finding_ids=matched_ids,
                evidence_digests=evidence_digests,
                rationale=rationale,
            )
        )

    return tuple(assessments)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def analyze_bundle(
    target_path: str,
    artifacts: Sequence[ArtifactDigest],
    servers: Sequence[McpServerSpec],
    *,
    generated_at: datetime | None = None,
    client_profiles: Sequence[ClientPermissionProfile] = (),
    instruction_hints: Sequence[InstructionFindingHint] = (),
    tool_annotations: Sequence[ToolAnnotationHint] = (),
    parse_errors: Sequence[IngestParseError] = (),
    skills: Sequence[SkillBundleSpec] | None = None,
    target_root: Path | None = None,
) -> AuditBundle:
    """Run deterministic rule evaluation, capability graph analysis, and regulatory compilation."""
    ordered_artifacts = tuple(sorted(artifacts, key=lambda a: (a.path, a.sha256)))
    ordered_servers = tuple(sorted(servers, key=lambda s: (s.name, s.loc)))
    ordered_profiles = tuple(sorted(client_profiles, key=lambda p: (p.source_path, p.client.value)))
    ordered_hints = tuple(
        sorted(instruction_hints, key=lambda h: (h.source_path, h.line, h.kind, h.detail))
    )
    ordered_annotations = tuple(
        sorted(
            tool_annotations,
            key=lambda t: (t.server_name, t.tool_name, t.source_path, t.line or 0),
        )
    )
    ordered_parse_errors = tuple(sorted(parse_errors, key=lambda e: (e.path, e.error)))
    if skills is None:
        resolved_skills = (
            discover_skill_bundles(target_root)
            if target_root is not None and target_root.exists()
            else ()
        )
    else:
        resolved_skills = tuple(skills)
    ordered_skills = tuple(sorted(resolved_skills, key=lambda s: (s.entry_path, s.name)))
    artifact_index = _build_artifact_index(ordered_artifacts)

    findings: list[Finding] = []
    findings.extend(
        _evaluate_supply_chain_and_config(
            target_path,
            ordered_artifacts,
            ordered_servers,
            artifact_index,
            target_root=target_root,
        )
    )
    findings.extend(_evaluate_parse_errors(ordered_parse_errors, artifact_index))
    findings.extend(
        _evaluate_ast_and_permissions(
            _apply_mcpgov_runtime_controls(ordered_servers, target_root), artifact_index
        )
    )
    findings.extend(_evaluate_client_profiles(ordered_profiles, artifact_index))
    findings.extend(_evaluate_instruction_hints(ordered_hints, artifact_index))
    findings.extend(
        _evaluate_tool_annotations(ordered_annotations, ordered_servers, artifact_index)
    )
    findings.extend(_evaluate_skills(ordered_skills, artifact_index))
    flow_edges, flow_findings = build_capability_graph(ordered_servers, artifact_index)
    findings.extend(flow_findings)

    # Deduplicate defensively and sort deterministically
    unique_findings: dict[str, Finding] = {}
    for finding in findings:
        unique_findings.setdefault(finding.finding_id, finding)

    sorted_findings = tuple(
        sorted(
            unique_findings.values(),
            key=lambda f: (
                _SEVERITY_RANK[f.severity],
                f.rule_id,
                f.artifact_path,
                f.line or 0,
                f.server_name or "",
                f.finding_id,
            ),
        )
    )

    assessments = compile_assessments(
        ordered_artifacts, ordered_servers, sorted_findings, flow_edges
    )

    trifecta_count = sum(1 for f in sorted_findings if f.rule_id == "MCP-FLOW-001")
    timestamp = generated_at if generated_at is not None else datetime.now(UTC)

    return AuditBundle(
        target_path=target_path,
        generated_at=timestamp,
        artifacts=ordered_artifacts,
        servers=ordered_servers,
        flow_edges=flow_edges,
        findings=sorted_findings,
        assessments=assessments,
        client_profiles=ordered_profiles,
        skills=ordered_skills,
        metadata={
            "artifact_count": str(len(ordered_artifacts)),
            "server_count": str(len(ordered_servers)),
            "client_profile_count": str(len(ordered_profiles)),
            "skill_count": str(len(ordered_skills)),
            "finding_count": str(len(sorted_findings)),
            "flow_edge_count": str(len(flow_edges)),
            "assessment_count": str(len(assessments)),
            "lethal_trifecta_count": str(trifecta_count),
        },
    )
