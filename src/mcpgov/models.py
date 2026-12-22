"""Immutable domain and compliance schemas for mcpgov."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    PlainValidator,
    WithJsonSchema,
    field_validator,
    model_validator,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _empty_str_map() -> MappingProxyType[str, str]:
    return MappingProxyType({})


def _validate_str_mapping(value: Any) -> MappingProxyType[str, str]:
    if not isinstance(value, Mapping):
        raise ValueError("Expected a mapping of str -> str")
    out: dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("Mapping keys and values must be str")
        out[k] = v
    return MappingProxyType(out)


def _serialize_str_mapping(value: Mapping[str, str]) -> dict[str, str]:
    return dict(value)


ImmutableStrMap = Annotated[
    Mapping[str, str],
    PlainValidator(_validate_str_mapping),
    PlainSerializer(_serialize_str_mapping, return_type=dict[str, str]),
    WithJsonSchema({"type": "object", "additionalProperties": {"type": "string"}}),
]

NonEmptyStr = Annotated[str, Field(min_length=1)]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _FrozenModel(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        strict=True,
        arbitrary_types_allowed=True,
    )


class Capability(StrEnum):
    """Canonical capability taxonomy for MCP servers and tool handlers."""

    FS_READ = "fs_read"
    FS_WRITE = "fs_write"
    EXEC_SHELL = "exec_shell"
    NET_EGRESS = "net_egress"
    UNTRUSTED_INGRESS = "untrusted_ingress"
    SECRET_ENV = "secret_env"
    DB_ACCESS = "db_access"
    HUMAN_APPROVAL = "human_approval"
    AUDIT_LOG = "audit_log"


class ArtifactKind(StrEnum):
    """Category of a statically ingested repository artifact."""

    MCP_CONFIG = "mcp_config"
    CLIENT_CONFIG = "client_config"
    TOOL_MANIFEST = "tool_manifest"
    INSTRUCTION = "instruction"
    LOCKFILE = "lockfile"
    SOURCE_PYTHON = "source_python"
    SOURCE_TS = "source_ts"
    SOURCE_JS = "source_js"
    SKILL_BUNDLE = "skill_bundle"
    SKILL_SCRIPT = "skill_script"
    POLICY = "policy"
    OTHER = "other"


class TransportKind(StrEnum):
    """MCP server transport mechanism."""

    STDIO = "stdio"
    HTTP = "http"
    SSE = "sse"
    STREAMABLE_HTTP = "streamable_http"
    UNKNOWN = "unknown"


class RiskClass(StrEnum):
    """Risk classification for compositional cross-server capability flows."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Severity(StrEnum):
    """Finding severity level."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Framework(StrEnum):
    """Supported governance and regulatory frameworks."""

    EU_AI_ACT = "eu_ai_act"
    ISO_42001 = "iso_42001"
    NIST_AI_RMF = "nist_ai_rmf"
    NIST_AI_600_1 = "nist_ai_600_1"


class ObligationType(StrEnum):
    """Nature of a regulatory or standard control obligation."""

    TECHNICAL = "technical"
    PROCEDURAL = "procedural"
    DOCUMENTATION = "documentation"
    GOVERNANCE = "governance"


class AssessmentStatus(StrEnum):
    """What the checks can say about a control. None of these words means that it is met."""

    OPEN = "open"
    NO_FINDINGS = "no_findings"
    NEEDS_REVIEW = "needs_review"
    NOT_APPLICABLE = "not_applicable"


class ClientKind(StrEnum):
    """Supported AI coding client ecosystems."""

    CLAUDE_CODE = "claude_code"
    CURSOR = "cursor"
    VSCODE_COPILOT = "vscode_copilot"
    CODEX_CLI = "codex_cli"
    OPENCODE = "opencode"
    GEMINI_CLI = "gemini_cli"
    ANTIGRAVITY = "antigravity"
    OPENCLAW = "openclaw"
    CLINE = "cline"
    ROO_CODE = "roo_code"
    WINDSURF = "windsurf"
    KIRO = "kiro"


class ConfigScope(StrEnum):
    """Configuration precedence scope for client permission profiles."""

    MANAGED = "managed"
    USER = "user"
    PROJECT = "project"
    LOCAL = "local"


class PermissionSurface(StrEnum):
    """Normalized execution or access surface governed by a client permission rule."""

    SHELL = "shell"
    FS_READ = "fs_read"
    FS_WRITE = "fs_write"
    NET_FETCH = "net_fetch"
    MCP_TOOL = "mcp_tool"
    EXTERNAL_DIR = "external_dir"
    HOOK_EXEC = "hook_exec"
    ALL = "all"


class PermissionDecision(StrEnum):
    """Effective decision for a normalized client permission rule."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class MatchKind(StrEnum):
    """Pattern matching semantics for a normalized permission rule."""

    EXACT = "exact"
    PREFIX = "prefix"
    GLOB = "glob"
    REGEX = "regex"


class NormalizedPermissionRule(_FrozenModel):
    """Client-agnostic normalized permission rule."""

    client: ClientKind
    scope: ConfigScope
    source_path: NonEmptyStr
    line: int | None = None
    surface: PermissionSurface
    decision: PermissionDecision
    pattern: NonEmptyStr
    match_kind: MatchKind = MatchKind.GLOB
    precedence: int = Field(default=0, ge=0)
    raw: str | None = None


class SandboxPosture(_FrozenModel):
    """Normalized client sandbox isolation posture."""

    enabled: bool = False
    enforced_on_windows: bool = False
    network_restricted: bool = False
    writable_roots: tuple[str, ...] = ()
    excluded_commands: tuple[str, ...] = ()
    allow_unsandboxed_escape: bool = False
    legacy_conflict: bool = False


class ClientPermissionProfile(_FrozenModel):
    """Unified least-privilege posture extracted from a client configuration file."""

    client: ClientKind
    scope: ConfigScope
    source_path: NonEmptyStr
    default_mode: str = "ask"
    yolo_mode: bool = False
    classifier_auto_mode: bool = False
    bypass_mode_disabled: bool = False
    enable_all_project_mcp: bool = False
    sandbox: SandboxPosture = Field(default_factory=SandboxPosture)
    rules: tuple[NormalizedPermissionRule, ...] = ()
    repo_exec_hooks: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


class InstructionFindingHint(_FrozenModel):
    """Static indicator of instruction or tool-description prompt/Unicode injection."""

    source_path: NonEmptyStr
    line: int
    kind: NonEmptyStr
    detail: NonEmptyStr


class ToolAnnotationHint(_FrozenModel):
    """Extracted MCP tool metadata and MCP ToolAnnotations hints."""

    server_name: NonEmptyStr
    tool_name: NonEmptyStr
    source_path: NonEmptyStr
    line: int | None = None
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    open_world_hint: bool | None = None
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)


class SkillIndicator(_FrozenModel):
    """Sanitized static security indicator extracted from a skill bundle or slash command."""

    rule_id: NonEmptyStr
    kind: NonEmptyStr
    source_path: NonEmptyStr
    line: int | None = Field(default=None, ge=1)
    severity: Severity
    detail: NonEmptyStr
    matched_label: str = ""


class SkillBundleSpec(_FrozenModel):
    """Normalized static specification of an Agent Skill or slash-command bundle."""

    name: NonEmptyStr
    description: str = ""
    entry_path: NonEmptyStr
    root_dir: NonEmptyStr
    ecosystem: NonEmptyStr = "generic"
    is_slash_command: bool = False
    has_frontmatter: bool = False
    frontmatter_error: str | None = None
    bundled_files: tuple[NonEmptyStr, ...] = ()
    scripts: tuple[NonEmptyStr, ...] = ()
    references: tuple[NonEmptyStr, ...] = ()
    assets: tuple[NonEmptyStr, ...] = ()
    symlink_escapes: tuple[NonEmptyStr, ...] = ()
    indicators: tuple[SkillIndicator, ...] = ()
    metadata: ImmutableStrMap = Field(default_factory=_empty_str_map)


class ArtifactDigest(_FrozenModel):
    """Cryptographic digest binding a statically inspected file to evidence."""

    path: NonEmptyStr
    sha256: Sha256Hex
    kind: ArtifactKind
    size_bytes: int = Field(default=0, ge=0)

    @field_validator("path")
    @classmethod
    def _validate_relative_path(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("Artifact path must not contain null bytes")
        if value.startswith(("/", "\\")) or _WIN_DRIVE_RE.match(value) or Path(value).is_absolute():
            raise ValueError(f"Artifact path must be relative, got absolute path: {value}")
        parts = re.split(r"[\\/]", value)
        if any(part == ".." for part in parts):
            raise ValueError(f"Artifact path must not contain '..' traversal segments: {value}")
        return value


class McpServerSpec(_FrozenModel):
    """Normalized static specification of a configured MCP server."""

    name: NonEmptyStr
    transport: TransportKind
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    env_keys: frozenset[str] = frozenset()
    pinned: bool = False
    version_ref: str | None = None
    capabilities: frozenset[Capability] = frozenset()
    loc: NonEmptyStr
    tools: tuple[str, ...] = ()
    egress_hosts: frozenset[str] = frozenset()
    metadata: ImmutableStrMap = Field(default_factory=_empty_str_map)

    @field_validator("env_keys")
    @classmethod
    def _validate_env_keys(cls, value: frozenset[str]) -> frozenset[str]:
        for key in value:
            if not key or "=" in key:
                raise ValueError(
                    "env_keys must contain non-empty variable names only, never key=value pairs"
                )
        return value


class FlowEdge(_FrozenModel):
    """Directed cross-server capability flow edge (e.g., lethal trifecta path)."""

    src_server: NonEmptyStr
    dst_server: NonEmptyStr
    capabilities: frozenset[Capability] = Field(min_length=1)
    risk_class: RiskClass
    rationale: str = ""


class ControlRef(_FrozenModel):
    """Reference to a specific regulatory or governance control."""

    framework: Framework
    control_id: NonEmptyStr
    title: NonEmptyStr
    obligation_type: ObligationType


class Finding(_FrozenModel):
    """Deterministic static analysis finding anchored to a file location."""

    finding_id: NonEmptyStr
    rule_id: NonEmptyStr
    title: NonEmptyStr
    description: NonEmptyStr
    severity: Severity
    artifact_path: NonEmptyStr
    line: int | None = Field(default=None, ge=1)
    server_name: str | None = None
    capabilities: frozenset[Capability] = frozenset()
    control_ids: tuple[NonEmptyStr, ...] = ()
    evidence_digests: tuple[Sha256Hex, ...] = ()
    remediation: str = ""
    metadata: ImmutableStrMap = Field(default_factory=_empty_str_map)


class ControlAssessment(_FrozenModel):
    """Compiled compliance assessment for a single regulatory control."""

    control: ControlRef
    status: AssessmentStatus
    finding_ids: tuple[NonEmptyStr, ...] = ()
    evidence_digests: tuple[Sha256Hex, ...] = ()
    rationale: str = ""


class AuditBundle(_FrozenModel):
    """Complete, tamper-evident static governance audit bundle."""

    schema_version: NonEmptyStr = "1.0.0"
    target_path: NonEmptyStr
    generated_at: datetime
    tool_version: NonEmptyStr = "0.1.0"
    artifacts: tuple[ArtifactDigest, ...] = ()
    servers: tuple[McpServerSpec, ...] = ()
    flow_edges: tuple[FlowEdge, ...] = ()
    findings: tuple[Finding, ...] = ()
    assessments: tuple[ControlAssessment, ...] = ()
    client_profiles: tuple[ClientPermissionProfile, ...] = ()
    skills: tuple[SkillBundleSpec, ...] = ()
    metadata: ImmutableStrMap = Field(default_factory=_empty_str_map)

    @field_validator("generated_at")
    @classmethod
    def _validate_tz_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("generated_at must be timezone-aware")
        return value

    @model_validator(mode="after")
    def _validate_referential_integrity(self) -> AuditBundle:
        finding_ids: set[str] = set()
        for finding in self.findings:
            if finding.finding_id in finding_ids:
                raise ValueError(f"Duplicate finding_id: {finding.finding_id}")
            finding_ids.add(finding.finding_id)

        artifact_digests = {artifact.sha256 for artifact in self.artifacts}
        for finding in self.findings:
            for digest in finding.evidence_digests:
                if not _SHA256_RE.match(digest) or digest not in artifact_digests:
                    raise ValueError(
                        f"Finding {finding.finding_id} references unknown artifact digest: {digest}"
                    )

        for assessment in self.assessments:
            for fid in assessment.finding_ids:
                if fid not in finding_ids:
                    raise ValueError(
                        f"Assessment {assessment.control.control_id} references "
                        f"unknown finding_id: {fid}"
                    )
            for digest in assessment.evidence_digests:
                if digest not in artifact_digests:
                    raise ValueError(
                        f"Assessment {assessment.control.control_id} references "
                        f"unknown artifact digest: {digest}"
                    )

        server_names = {server.name for server in self.servers}
        for edge in self.flow_edges:
            if edge.src_server not in server_names:
                raise ValueError(f"FlowEdge references unknown src_server: {edge.src_server}")
            if edge.dst_server not in server_names:
                raise ValueError(f"FlowEdge references unknown dst_server: {edge.dst_server}")

        return self
