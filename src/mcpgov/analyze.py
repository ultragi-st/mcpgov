"""Deterministic static rule engine, capability graph, and regulatory compiler."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import PurePosixPath, PureWindowsPath

from mcpgov.models import (
    ArtifactDigest,
    ArtifactKind,
    AssessmentStatus,
    AuditBundle,
    Capability,
    ControlAssessment,
    ControlRef,
    Finding,
    FlowEdge,
    Framework,
    McpServerSpec,
    ObligationType,
    RiskClass,
    Severity,
    TransportKind,
)

# ---------------------------------------------------------------------------
# Constants & detection patterns
# ---------------------------------------------------------------------------

_EPHEMERAL_RUNNERS: frozenset[str] = frozenset(
    {"npx", "uvx", "docker", "podman", "bunx", "pnpm", "pipx"}
)

_SHELL_INTERPRETERS: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"}
)

_SHELL_EXEC_FLAGS: frozenset[str] = frozenset({"-c", "/c", "-command", "-encodedcommand", "-enc"})

_SHELL_META_RE = re.compile(r"(?:&&|\|\||[;|`]|\$\(|>>?|<<?)")

_PATH_TRAVERSAL_RE = re.compile(r"(?:^|[\\/=])\.\.(?:[\\/]|$)")

_MUTABLE_REFS: frozenset[str] = frozenset({"latest", "@latest", "main", "master", "head", "*", ""})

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

_HIGH_PRIV_SECRET_RE = re.compile(
    r"(?:AWS_SECRET_ACCESS_KEY|PRIVATE_?KEY|ROOT_|ADMIN_|MASTER_KEY|SUDO|^\*$|^ALL$)",
    re.IGNORECASE,
)

_WILDCARD_HOSTS: frozenset[str] = frozenset({"*", "0.0.0.0", "0.0.0.0/0", "::/0", "*.*"})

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
    # Handle both POSIX and Windows executable paths
    name = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    lowered = name.lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if lowered.endswith(suffix):
            return lowered[: -len(suffix)]
    return lowered


def _has_wildcard_host(hosts: frozenset[str]) -> bool:
    for host in hosts:
        h = host.strip().lower()
        if h in _WILDCARD_HOSTS or h.startswith("*.") or "*" in h:
            return True
    return False


def _has_strict_egress_allowlist(server: McpServerSpec) -> bool:
    if server.metadata.get("dynamic_egress", "").lower() == "true":
        return False
    if server.metadata.get("egress_allowlist_explicit", "").lower() == "false":
        return False
    return bool(server.egress_hosts) and not _has_wildcard_host(server.egress_hosts)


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


# ---------------------------------------------------------------------------
# Rule evaluation: Config & Supply-Chain (MCP-SC-*, MCP-CFG-*)
# ---------------------------------------------------------------------------


def _evaluate_supply_chain_and_config(
    target_path: str,
    artifacts: Sequence[ArtifactDigest],
    servers: Sequence[McpServerSpec],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []

    # MCP-SC-002: Missing lockfile / dependency provenance when servers exist
    has_lockfile = any(a.kind == ArtifactKind.LOCKFILE for a in artifacts)
    if servers and not has_lockfile:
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
                title="Missing dependency lockfile for MCP server provenance",
                description=(
                    f"Discovered {len(servers)} MCP server(s) without any lockfile artifact "
                    "(e.g. uv.lock, package-lock.json, requirements.txt) to pin transitive "
                    "dependencies."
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
                    "Commit a cryptographic lockfile (uv.lock, package-lock.json, or hashed "
                    "requirements.txt) covering all MCP server runtime dependencies."
                ),
            )
        )

    for server in servers:
        art_path, line = _parse_loc(server.loc)
        digests = _resolve_digests(art_path, artifact_index)
        cmd = _command_basename(server.command)
        args_joined = " ".join(server.args)

        # MCP-SC-001: Unpinned npx / uvx / docker / mutable version ref
        version_ref_norm = (server.version_ref or "").strip().lower()
        is_mutable_ref = (
            version_ref_norm in _MUTABLE_REFS
            or version_ref_norm.startswith(("^", "~", ">=", ">", "*"))
            or bool(_MUTABLE_ARG_RE.search(args_joined))
        )
        if not server.pinned and (cmd in _EPHEMERAL_RUNNERS or is_mutable_ref):
            severity = (
                Severity.CRITICAL
                if cmd in _EPHEMERAL_RUNNERS and bool(_MUTABLE_ARG_RE.search(args_joined))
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
                        "Pin MCP server packages to exact immutable versions or SHA-256 container "
                        "digests instead of @latest, :latest, or unpinned npx/uvx invocations."
                    ),
                )
            )

        # MCP-CFG-001: Shell injection / unsafe shell wrapper in config hooks
        lower_args = [a.lower() for a in server.args]
        uses_shell_wrapper = cmd in _SHELL_INTERPRETERS and any(
            flag in lower_args for flag in _SHELL_EXEC_FLAGS
        )
        has_shell_meta = any(_SHELL_META_RE.search(arg) for arg in server.args)
        if uses_shell_wrapper or has_shell_meta:
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-001", server.name, server.loc),
                    rule_id="MCP-CFG-001",
                    title=f"Shell injection or unsafe shell hook in MCP config ({server.name})",
                    description=(
                        f"Server '{server.name}' invokes a shell interpreter or passes shell "
                        "metacharacters in configuration arguments, creating a command-injection "
                        "surface."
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
                        "Invoke the target binary directly via argv without wrapping in sh/bash/"
                        "cmd/powershell or passing shell metacharacters."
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
                    description=(
                        f"Server '{server.name}' uses " + " and ".join(reasons) + "."
                    ),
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
        secret_keys = sorted(k for k in server.env_keys if _SECRET_ENV_RE.search(k))
        high_priv_keys = sorted(k for k in server.env_keys if _HIGH_PRIV_SECRET_RE.search(k))
        risky_companion = bool(
            server.capabilities
            & {Capability.UNTRUSTED_INGRESS, Capability.NET_EGRESS, Capability.EXEC_SHELL}
        )
        is_overbroad_secrets = (
            len(secret_keys) >= 3
            or bool(high_priv_keys)
            or (len(secret_keys) >= 2 and risky_companion)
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
                        f"Server '{server.name}' exposes broad or high-privilege secret "
                        f"environment variables ({listed}) expanding credential blast radius."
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
                        "Scope credentials strictly per server using short-lived, least-privilege "
                        "tokens and remove unnecessary secret environment variables."
                    ),
                )
            )

        # MCP-CFG-004: Missing or wildcard egress allowlist
        has_network_surface = Capability.NET_EGRESS in server.capabilities or server.transport in {
            TransportKind.HTTP,
            TransportKind.SSE,
            TransportKind.STREAMABLE_HTTP,
        }
        if has_network_surface and not _has_strict_egress_allowlist(server):
            reason = (
                "wildcard egress host pattern"
                if _has_wildcard_host(server.egress_hosts)
                else "no egress host allowlist configured"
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
                        "Define an explicit, non-wildcard egress host allowlist and enforce it "
                        "at the network or proxy boundary."
                    ),
                )
            )

        # MCP-CFG-005: Path traversal in command or arguments
        cmd_and_args = ([server.command] if server.command else []) + list(server.args)
        traversal_tokens = [tok for tok in cmd_and_args if _PATH_TRAVERSAL_RE.search(tok)]
        if traversal_tokens:
            findings.append(
                Finding(
                    finding_id=_make_finding_id("MCP-CFG-005", server.name, server.loc),
                    rule_id="MCP-CFG-005",
                    title=f"Path traversal in MCP server configuration ({server.name})",
                    description=(
                        f"Server '{server.name}' passes parent-directory path traversal ('..') "
                        f"in configuration command or arguments ({', '.join(traversal_tokens)}), "
                        "risking workspace boundary escape."
                    ),
                    severity=Severity.HIGH,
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
                        "Replace relative '..' path traversal segments with canonical paths "
                        "strictly scoped within the workspace boundary."
                    ),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Rule evaluation: AST & Tool-Permission (MCP-AST-*, MCP-PERM-*)
# ---------------------------------------------------------------------------


def _evaluate_ast_and_permissions(
    servers: Sequence[McpServerSpec],
    artifact_index: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []

    for server in servers:
        art_path, line = _parse_loc(server.loc)
        digests = _resolve_digests(art_path, artifact_index)
        is_sandboxed = server.metadata.get("sandboxed", "").lower() == "true"
        has_hitl = Capability.HUMAN_APPROVAL in server.capabilities
        sinks_meta = server.metadata.get("ast_sinks", "")
        has_eval_sink = any(sink in sinks_meta for sink in _EVAL_SINKS)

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
                        "Remove eval/shell sinks or isolate execution inside an unprivileged "
                        "sandbox with strict syscall and filesystem restrictions."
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
                        "Restrict filesystem writes to an explicit chrooted/allowlisted workspace "
                        "directory and canonicalize paths against traversal."
                    ),
                )
            )

        # MCP-AST-003: Unconstrained programmatic egress in tool implementation
        is_code_or_tools = (
            _is_source_path(art_path)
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
                        "network requests without an allowlisted destination boundary."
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
                        "Validate outbound request URLs against a static host allowlist and "
                        "block arbitrary user- or model-supplied URLs."
                    ),
                )
            )

        # MCP-PERM-001: Destructive tools or capabilities lacking HITL approval
        destructive_tools = sorted(t for t in server.tools if _DESTRUCTIVE_TOOL_RE.search(t))
        destructive_caps = server.capabilities & _DESTRUCTIVE_CAPABILITIES
        if not has_hitl and (destructive_caps or destructive_tools):
            severity = (
                Severity.CRITICAL
                if (Capability.EXEC_SHELL in destructive_caps and destructive_tools)
                else Severity.HIGH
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
                    remediation=(
                        "Require explicit human-in-the-loop confirmation before invoking "
                        "destructive, state-mutating, or shell-executing MCP tools."
                    ),
                )
            )

        # MCP-PERM-002: Missing audit-log / record-keeping hook
        needs_audit = bool(server.capabilities & _AUDITABLE_CAPABILITIES) or bool(server.tools)
        if needs_audit and Capability.AUDIT_LOG not in server.capabilities:
            high_impact = bool(
                server.capabilities
                & {Capability.EXEC_SHELL, Capability.DB_ACCESS, Capability.SECRET_ENV}
            )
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
                        "Emit tamper-evident structured audit logs capturing tool invocation "
                        "timestamps, caller identity, parameters (redacted), and outcomes."
                    ),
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
    ordered = sorted(servers, key=lambda s: s.name)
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
    #    without HITL approval or strict egress allowlist on the egress sink.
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
                            f"network egress ({egr.name}) without a HITL approval gate or strict "
                            "egress host allowlist."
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
                            "Break the lethal trifecta by adding a human-in-the-loop approval "
                            "gate on egress, enforcing a strict non-wildcard egress allowlist, "
                            "or isolating untrusted-ingress servers from credentialed workspaces."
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
                        f"Untrusted ingress to unguarded shell execution "
                        f"({ing.name} -> {exe.name})"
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
                        "Require HITL confirmation before shell execution or separate "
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
      when at least one MCP server was inspected with zero mapped findings, and NEEDS_REVIEW
      when no servers were available to evaluate.
    """
    all_artifact_digests = tuple(sorted({a.sha256 for a in artifacts}))
    findings_by_control: dict[str, list[Finding]] = {c.control_id: [] for c in CONTROL_CATALOG}
    for finding in findings:
        for cid in finding.control_ids:
            if cid in findings_by_control:
                findings_by_control[cid].append(finding)

    has_servers = len(servers) > 0
    has_doc_artifacts = any(
        a.kind in {ArtifactKind.INSTRUCTION, ArtifactKind.POLICY} for a in artifacts
    )
    all_have_audit = has_servers and all(Capability.AUDIT_LOG in s.capabilities for s in servers)
    any_has_hitl = any(Capability.HUMAN_APPROVAL in s.capabilities for s in servers)
    has_opaque_server = any(
        "source_file" not in s.metadata and not s.tools and not s.capabilities for s in servers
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
                    f"No MCP servers were discovered to verify technical control "
                    f"{control.control_id}; manual review required."
                )
                evidence_digests = all_artifact_digests
            elif control.control_id in logging_control_ids and not all_have_audit:
                status = AssessmentStatus.NEEDS_REVIEW
                rationale = (
                    f"No positive static audit-logging evidence was verified across all "
                    f"{len(servers)} MCP server(s) for {control.control_id}; "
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
                    f"{len(servers)} MCP server(s) with 0 mapped findings "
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
) -> AuditBundle:
    """Run deterministic rule evaluation, capability graph analysis, and regulatory compilation."""
    ordered_artifacts = tuple(sorted(artifacts, key=lambda a: (a.path, a.sha256)))
    ordered_servers = tuple(sorted(servers, key=lambda s: (s.name, s.loc)))
    artifact_index = _build_artifact_index(ordered_artifacts)

    findings: list[Finding] = []
    findings.extend(
        _evaluate_supply_chain_and_config(
            target_path, ordered_artifacts, ordered_servers, artifact_index
        )
    )
    findings.extend(_evaluate_ast_and_permissions(ordered_servers, artifact_index))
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
        metadata={
            "artifact_count": str(len(ordered_artifacts)),
            "server_count": str(len(ordered_servers)),
            "finding_count": str(len(sorted_findings)),
            "flow_edge_count": str(len(flow_edges)),
            "assessment_count": str(len(assessments)),
            "lethal_trifecta_count": str(trifecta_count),
        },
    )
