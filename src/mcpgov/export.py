"""Deterministic compliance and evidence exporters for mcpgov."""

from __future__ import annotations

import hashlib
import uuid
from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from mcpgov.models import (
    ArtifactDigest,
    AssessmentStatus,
    AuditBundle,
    Capability,
    ClientPermissionProfile,
    ControlAssessment,
    Finding,
    FlowEdge,
    Framework,
    McpServerSpec,
    Severity,
)

__all__ = [
    "SARIF_RULE_METADATA",
    "to_annex_iv_markdown",
    "to_json",
    "to_oscal_assessment_results",
    "to_oscal_component_definition",
    "to_sarif",
]

_SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"
_OSCAL_VERSION = "1.1.2"
_TOOL_NAME = "mcpgov"
_TOOL_INFO_URI = "https://github.com/ultragi-st/mcpgov"
# Every rule id is a heading in docs/rules.md, so GitHub gives it a lower-case anchor.
_RULES_DOC_URI = f"{_TOOL_INFO_URI}/blob/main/docs/rules.md"
_UUID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://mcpgov.dev/ns/oscal/v1")

SARIF_RULE_METADATA: dict[str, dict[str, Any]] = {
    "MCP-SC-001": {
        "name": "UnpinnedMcpServerDependency",
        "shortDescription": "Server version is not fixed",
        "fullDescription": "A server starts from a package version that can change.",
        "help": "Use an exact version, a 40-character commit SHA or a SHA-256 digest.",
        "tags": ("supply-chain", "pinning"),
    },
    "MCP-SC-002": {
        "name": "MissingDependencyLockfile",
        "shortDescription": "No package lockfile",
        "fullDescription": "There are MCP servers, but no package lockfile.",
        "help": "Commit a package lockfile.",
        "tags": ("supply-chain", "provenance"),
    },
    "MCP-CFG-001": {
        "name": "ShellOrInterpreterExecInConfig",
        "shortDescription": "Server started through a shell or inline code",
        "fullDescription": (
            "The configuration starts a shell or inline code, so text in the arguments can run "
            "as a command."
        ),
        "help": "Start the server program directly, with its arguments as a list.",
        "tags": ("command-injection", "shell-exec"),
    },
    "MCP-CFG-002": {
        "name": "InsecureOrDeprecatedTransport",
        "shortDescription": "Unencrypted or outdated connection",
        "fullDescription": "Traffic is not encrypted, or the transport is deprecated.",
        "help": "Use the Streamable HTTP transport over HTTPS.",
        "tags": ("transport-security", "tls"),
    },
    "MCP-CFG-003": {
        "name": "OverbroadSecretExposure",
        "shortDescription": "Server receives more secrets than it should",
        "fullDescription": (
            "A server receives secrets that it does not need, or that are too much for its risk."
        ),
        "help": (
            "Give the server only the secrets it needs, with limited rights and a short life."
        ),
        "tags": ("secrets", "least-privilege"),
    },
    "MCP-CFG-004": {
        "name": "MissingOrWildcardEgressAllowlist",
        "shortDescription": "No limit on the hosts a server can contact",
        "fullDescription": (
            "A server can use the network, and there is no list of allowed hosts or the list "
            "contains a wildcard."
        ),
        "help": "Allow only the hosts the server needs.",
        "tags": ("network-egress", "containment"),
    },
    "MCP-CFG-005": {
        "name": "PathTraversalOrOverbroadMount",
        "shortDescription": "Path or mount outside the project",
        "fullDescription": "A path or mount reaches outside the project (path traversal).",
        "help": "Keep paths and mounts inside the project folder.",
        "tags": ("path-traversal", "filesystem-isolation"),
    },
    "MCP-CFG-006": {
        "name": "MalformedConfigFailClosed",
        "shortDescription": "File that cannot be read",
        "fullDescription": (
            "A configuration file or tool manifest cannot be read, so its content was not checked."
        ),
        "help": "Fix the file and run the audit again.",
        "tags": ("fail-closed", "configuration"),
    },
    "MCP-CFG-007": {
        "name": "VariableThatLoadsCode",
        "shortDescription": "Variable that can load other code",
        "fullDescription": (
            "The environment of a server sets a variable that can load other code when it starts."
        ),
        "help": "Remove the variable from the `env` block of the server.",
        "tags": ("environment", "code-injection"),
    },
    "MCP-AST-001": {
        "name": "UnsandboxedShellOrDynamicEval",
        "shortDescription": "Commands or code run without a sandbox",
        "fullDescription": (
            "Server code runs shell commands or evaluates code, and no sandbox is declared."
        ),
        "help": "Remove the shell or `eval` call, or run the server in a sandbox.",
        "tags": ("code-execution", "sandbox"),
    },
    "MCP-AST-002": {
        "name": "UnsandboxedFilesystemWrite",
        "shortDescription": "File writes without a folder limit",
        "fullDescription": "Server code writes files, and nothing limits it to a folder.",
        "help": "Limit writes to one folder with a `path_jail` rule, a sandbox or deny rules.",
        "tags": ("filesystem", "sandbox"),
    },
    "MCP-AST-003": {
        "name": "UnconstrainedProgrammaticEgress",
        "shortDescription": "Network requests without a list of hosts",
        "fullDescription": (
            "Server code sends network requests, and there is no list of allowed hosts."
        ),
        "help": (
            "Check each address against a fixed list of hosts, or limit the network in the sandbox."
        ),
        "tags": ("network-egress", "exfiltration"),
    },
    "MCP-PERM-001": {
        "name": "DestructiveOperationWithoutHitl",
        "shortDescription": "Risky actions without human approval",
        "fullDescription": (
            "A server can write, delete or run commands, and no person has to approve it."
        ),
        "help": "Ask a person before these tools run, or block them with `mcpgov wrap`.",
        "tags": ("human-oversight", "least-privilege"),
    },
    "MCP-PERM-002": {
        "name": "MissingAuditLogging",
        "shortDescription": "No log of what a server does",
        "fullDescription": "No log was found for a server, so nobody can review its calls later.",
        "help": "Start the server through `mcpgov wrap`, or add a log to the server.",
        "tags": ("audit-logging", "record-keeping"),
    },
    "MCP-FLOW-001": {
        "name": "LethalTrifectaExfiltrationPath",
        "shortDescription": "Private data can leave through a chain of servers",
        "fullDescription": (
            "Together, the servers can read outside content, read private data and send data "
            "out, without approval or a list of allowed hosts."
        ),
        "help": (
            "Break one link: ask for approval before data is sent, limit the hosts, or separate "
            "the servers."
        ),
        "tags": ("lethal-trifecta", "data-exfiltration", "compositional-risk"),
    },
    "MCP-FLOW-002": {
        "name": "UntrustedIngressToShellExec",
        "shortDescription": "Outside content can lead to shell commands",
        "fullDescription": (
            "Text from outside can reach a server that runs shell commands, without human approval."
        ),
        "help": (
            "Ask for approval before shell commands, or do not use both servers in the same "
            "session."
        ),
        "tags": ("prompt-injection", "command-execution", "compositional-risk"),
    },
    "MCP-AGENT-001": {
        "name": "AgentAutoApproveOrBypassMode",
        "shortDescription": "AI client acts without asking",
        "fullDescription": (
            "The AI client runs tools without asking a person, or lets a model decide what to "
            "approve."
        ),
        "help": "Turn off the automatic mode and ask for approval.",
        "tags": ("client-permissions", "human-oversight", "least-privilege"),
    },
    "MCP-AGENT-002": {
        "name": "ShellAllowlistBypass",
        "shortDescription": "Allowed command can run other commands",
        "fullDescription": (
            "The list of allowed shell commands is too wide, so other commands can run without "
            "approval."
        ),
        "help": "Allow only the exact subcommands you need.",
        "tags": ("client-permissions", "shell-bypass", "command-injection"),
    },
    "MCP-AGENT-003": {
        "name": "CompositionalSelfApprovalEscalation",
        "shortDescription": "AI client can edit its own rules",
        "fullDescription": (
            "File edits are approved automatically, and no deny rule protects the files that "
            "limit the AI client."
        ),
        "help": "Add deny rules for those files. `mcpgov harden` shows them.",
        "tags": ("client-permissions", "self-escalation", "control-plane"),
    },
    "MCP-AGENT-004": {
        "name": "UntrustedRepoHooksOrSecretExposure",
        "shortDescription": "Repository can run commands or read secrets",
        "fullDescription": (
            "The settings in the repository run commands, open folders outside the project or "
            "leave secret files unprotected."
        ),
        "help": (
            "Remove commands from the settings in the repository, and add deny rules for secret "
            "files."
        ),
        "tags": ("client-permissions", "cve-2025-59536", "repo-hooks", "secrets"),
    },
    "MCP-AGENT-005": {
        "name": "ClientConfigHazardOrPrivilegeAsymmetry",
        "shortDescription": "Client setting that needs attention",
        "fullDescription": (
            "A client setting does not do what it seems to do, or one AI client is much looser "
            "than the others."
        ),
        "help": "Correct the setting. `mcpgov harden` shows the change it would make.",
        "tags": ("client-permissions", "cross-client-asymmetry", "configuration"),
    },
    "MCP-INJ-001": {
        "name": "InstructionOrMetadataInjection",
        "shortDescription": "Hidden or dangerous text in instructions",
        "fullDescription": (
            "An instruction file or tool description contains hidden characters, hidden comments "
            "or a dangerous instruction."
        ),
        "help": "Remove the text, and find out who added it.",
        "tags": ("prompt-injection", "trojan-unicode", "supply-chain"),
    },
    "MCP-SCHEMA-001": {
        "name": "DishonestAnnotationOrUnsafeInputSchema",
        "shortDescription": "Tool describes itself wrongly or accepts free text",
        "fullDescription": (
            "A tool says that it is safe but is not, or accepts free text where a command goes."
        ),
        "help": "Correct the hints, and limit the parameters with `enum` or `pattern`.",
        "tags": ("tool-annotations", "input-schema", "prompt-injection"),
    },
    "MCP-SKILL-001": {
        "name": "SkillHeaderOrLinkProblem",
        "shortDescription": "Skill header is wrong or a link leaves the folder",
        "fullDescription": (
            "The header of a skill is missing or wrong, or a symlink points outside the skill "
            "folder."
        ),
        "help": "Correct the header, or put the file inside the skill folder.",
        "tags": ("agent-skill", "provenance"),
    },
    "MCP-SKILL-002": {
        "name": "SecretInSkill",
        "shortDescription": "Secret inside a skill",
        "fullDescription": "A file of the skill contains what looks like a real secret.",
        "help": "Replace the secret at its provider, and remove it from the skill.",
        "tags": ("agent-skill", "secrets"),
    },
    "MCP-SKILL-003": {
        "name": "SkillRemoteDownload",
        "shortDescription": "Skill downloads code or instructions",
        "fullDescription": (
            "A skill downloads code or instructions when it runs, so they cannot be reviewed first."
        ),
        "help": "Keep the scripts and texts of the skill in the repository.",
        "tags": ("agent-skill", "supply-chain"),
    },
    "MCP-SKILL-004": {
        "name": "SkillCredentialsOrPersistence",
        "shortDescription": "Skill exposes credentials or stays on the computer",
        "fullDescription": (
            "A skill prints or sends credentials, or installs something that stays on the computer."
        ),
        "help": "Remove those orders from the skill.",
        "tags": ("agent-skill", "persistence"),
    },
    "MCP-SKILL-005": {
        "name": "SkillDangerousCode",
        "shortDescription": "Skill script runs dangerous code",
        "fullDescription": (
            "A script of the skill opens a remote shell, or runs encoded or evaluated text."
        ),
        "help": "Remove remote shells, encoded commands and calls that run text as code.",
        "tags": ("agent-skill", "code-execution"),
    },
}

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _iso_utc(dt: datetime) -> str:
    """Format a timezone-aware datetime as canonical RFC 3339 UTC string."""
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _normalize_uri(path: str) -> str:
    """Normalize filesystem paths to deterministic POSIX-style URIs."""
    return path.replace("\\", "/")


def _deterministic_uuid(*parts: str) -> str:
    """Generate a deterministic RFC 4122 UUIDv5 from ordered string parts."""
    payload = "\x1f".join(parts)
    return str(uuid.uuid5(_UUID_NAMESPACE, payload))


def _sha256_text(*parts: str) -> str:
    """Compute a deterministic SHA-256 hex digest over ordered string parts."""
    hasher = hashlib.sha256()
    for index, part in enumerate(parts):
        if index > 0:
            hasher.update(b"\x1f")
        hasher.update(part.encode("utf-8"))
    return hasher.hexdigest()


def _sorted_artifacts(bundle: AuditBundle) -> list[ArtifactDigest]:
    return sorted(bundle.artifacts, key=lambda a: (a.path, a.sha256, a.kind.value, a.size_bytes))


def _sorted_servers(bundle: AuditBundle) -> list[McpServerSpec]:
    return sorted(bundle.servers, key=lambda s: (s.name, s.loc, s.transport.value))


def _sorted_flow_edges(bundle: AuditBundle) -> list[FlowEdge]:
    return sorted(
        bundle.flow_edges,
        key=lambda e: (
            e.src_server,
            e.dst_server,
            e.risk_class.value,
            tuple(sorted(c.value for c in e.capabilities)),
            e.rationale,
        ),
    )


def _sorted_findings(bundle: AuditBundle) -> list[Finding]:
    return sorted(
        bundle.findings,
        key=lambda f: (
            f.rule_id,
            _normalize_uri(f.artifact_path),
            f.line if f.line is not None else 0,
            f.finding_id,
        ),
    )


def _sorted_assessments(bundle: AuditBundle) -> list[ControlAssessment]:
    return sorted(
        bundle.assessments,
        key=lambda a: (a.control.framework.value, a.control.control_id),
    )


def _sorted_client_profiles(bundle: AuditBundle) -> list[ClientPermissionProfile]:
    return sorted(
        bundle.client_profiles,
        key=lambda p: (_normalize_uri(p.source_path), p.client.value, p.scope.value),
    )


def _control_framework_map(bundle: AuditBundle) -> dict[str, set[str]]:
    """Map control_id -> set of framework values from bundle assessments."""
    mapping: dict[str, set[str]] = {}
    for assessment in bundle.assessments:
        mapping.setdefault(assessment.control.control_id, set()).add(
            assessment.control.framework.value
        )
    return mapping


def _finding_tags(finding: Finding, control_frameworks: dict[str, set[str]]) -> list[str]:
    """Build deterministic regulatory and capability tags for a finding."""
    tags: set[str] = {"security", "mcp-governance"}
    for cap in finding.capabilities:
        tags.add(f"capability:{cap.value}")
    for cid in finding.control_ids:
        tags.add(f"control:{cid}")
        for fw in control_frameworks.get(cid, ()):
            tags.add(f"framework:{fw}")
    return sorted(tags)


def _partial_fingerprints(finding: Finding) -> dict[str, str]:
    """Compute stable SARIF partialFingerprints for a finding."""
    norm_path = _normalize_uri(finding.artifact_path)
    line_str = str(finding.line) if finding.line is not None else "0"
    server_str = finding.server_name or ""
    caps_str = ",".join(sorted(c.value for c in finding.capabilities))
    controls_str = ",".join(sorted(set(finding.control_ids)))

    primary_location_hash = _sha256_text(finding.rule_id, norm_path, line_str, server_str)
    logical_fingerprint = _sha256_text(
        finding.rule_id, norm_path, server_str, caps_str, controls_str
    )
    return {
        "mcpgov/logicalFingerprint/v1": logical_fingerprint,
        "primaryLocationLineHash": primary_location_hash,
    }


def _oscal_status_from_assessment(status: AssessmentStatus) -> tuple[str, str]:
    """Map mcpgov AssessmentStatus to OSCAL 1.1.2 (state, reason).

    OSCAL has no word for "nothing found, nobody assessed it". Only a person can say
    ``satisfied``, so ``no_findings`` and ``needs_review`` are ``not-satisfied`` / ``other``.
    """
    if status is AssessmentStatus.OPEN:
        return ("not-satisfied", "fail")
    if status is AssessmentStatus.NOT_APPLICABLE:
        return ("satisfied", "not-applicable")
    return ("not-satisfied", "other")


def _escape_md_cell(value: str) -> str:
    """Escape pipe and newline characters for Markdown tables."""
    return value.replace("|", "\\|").replace("\r\n", " ").replace("\n", " ").strip()


def to_sarif(bundle: AuditBundle) -> dict[str, Any]:
    """Export an AuditBundle to an OASIS SARIF 2.1.0 dictionary."""
    findings = _sorted_findings(bundle)
    artifacts = _sorted_artifacts(bundle)
    control_frameworks = _control_framework_map(bundle)

    rules_by_id: dict[str, list[Finding]] = {}
    for finding in findings:
        rules_by_id.setdefault(finding.rule_id, []).append(finding)

    rule_ids_sorted = sorted(rules_by_id)
    rule_index_map = {rule_id: idx for idx, rule_id in enumerate(rule_ids_sorted)}

    rules: list[dict[str, Any]] = []
    for rule_id in rule_ids_sorted:
        group = rules_by_id[rule_id]
        # Pick highest-severity finding as representative for rule metadata
        rep = min(group, key=lambda f: (_SEVERITY_RANK[f.severity], f.finding_id))
        rule_meta = SARIF_RULE_METADATA.get(rule_id)
        rule_tags: set[str] = set()
        if rule_meta:
            rule_tags.update(rule_meta.get("tags", ()))
        rule_controls: set[str] = set()
        remediations: list[str] = []
        for item in group:
            rule_tags.update(_finding_tags(item, control_frameworks))
            rule_controls.update(item.control_ids)
            if item.remediation and item.remediation not in remediations:
                remediations.append(item.remediation)

        rule_obj: dict[str, Any] = {
            "id": rule_id,
            "name": rule_meta["name"] if rule_meta else rep.title,
            "shortDescription": {"text": rule_meta["shortDescription"] if rule_meta else rep.title},
            "fullDescription": {
                "text": rule_meta["fullDescription"] if rule_meta else rep.description
            },
            "defaultConfiguration": {
                "level": _SEVERITY_TO_SARIF_LEVEL[rep.severity],
            },
            "helpUri": f"{_RULES_DOC_URI}#{rule_id.lower()}",
            "properties": {
                "controls": sorted(rule_controls),
                "precision": "high",
                "security-severity": _SEVERITY_TO_SECURITY_SCORE[rep.severity],
                "tags": sorted(rule_tags),
            },
        }
        help_parts = sorted(remediations)
        if not help_parts and rule_meta:
            help_parts = [str(rule_meta["help"])]
        if help_parts:
            rule_obj["help"] = {"text": " ".join(help_parts)}
        rules.append(rule_obj)

    sarif_artifacts: list[dict[str, Any]] = [
        {
            "hashes": {"sha-256": artifact.sha256},
            "length": artifact.size_bytes,
            "location": {"uri": _normalize_uri(artifact.path)},
            "properties": {"kind": artifact.kind.value},
            "roles": ["analysisTarget"],
        }
        for artifact in artifacts
    ]

    results: list[dict[str, Any]] = []
    for finding in findings:
        physical_location: dict[str, Any] = {
            "artifactLocation": {"uri": _normalize_uri(finding.artifact_path)},
        }
        if finding.line is not None:
            physical_location["region"] = {"startLine": finding.line}

        props: dict[str, Any] = {
            "capabilities": sorted(c.value for c in finding.capabilities),
            "controlIds": sorted(set(finding.control_ids)),
            "evidenceDigests": sorted(set(finding.evidence_digests)),
            "findingId": finding.finding_id,
            "severity": finding.severity.value,
            "tags": _finding_tags(finding, control_frameworks),
            "title": finding.title,
        }
        if finding.server_name is not None:
            props["serverName"] = finding.server_name
        if finding.remediation:
            props["remediation"] = finding.remediation
        if finding.metadata:
            props["metadata"] = {k: finding.metadata[k] for k in sorted(finding.metadata)}

        message_text = (
            finding.description
            if finding.description.startswith(finding.title)
            else f"{finding.title}: {finding.description}"
        )

        results.append(
            {
                "level": _SEVERITY_TO_SARIF_LEVEL[finding.severity],
                "locations": [{"physicalLocation": physical_location}],
                "message": {"text": message_text},
                "partialFingerprints": _partial_fingerprints(finding),
                "properties": props,
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index_map[finding.rule_id],
            }
        )

    return {
        "$schema": _SARIF_SCHEMA_URI,
        "version": _SARIF_VERSION,
        "runs": [
            {
                "artifacts": sarif_artifacts,
                "invocations": [
                    {
                        "endTimeUtc": _iso_utc(bundle.generated_at),
                        "executionSuccessful": True,
                        "properties": {
                            "schemaVersion": bundle.schema_version,
                            "targetPath": _normalize_uri(bundle.target_path),
                        },
                    }
                ],
                "results": results,
                "tool": {
                    "driver": {
                        "informationUri": _TOOL_INFO_URI,
                        "name": _TOOL_NAME,
                        "rules": rules,
                        "version": bundle.tool_version,
                    }
                },
            }
        ],
    }


def to_oscal_assessment_results(bundle: AuditBundle) -> dict[str, Any]:
    """Export an AuditBundle to a NIST OSCAL 1.1.2 assessment-results dictionary."""
    timestamp = _iso_utc(bundle.generated_at)
    norm_target = _normalize_uri(bundle.target_path)
    artifacts = _sorted_artifacts(bundle)
    findings = _sorted_findings(bundle)
    assessments = _sorted_assessments(bundle)
    flow_edges = _sorted_flow_edges(bundle)

    # 1. Build observations binding every artifact's SHA-256 digest
    observations: list[dict[str, Any]] = []
    digest_to_obs_uuids: dict[str, list[str]] = {}

    for artifact in artifacts:
        norm_path = _normalize_uri(artifact.path)
        obs_uuid = _deterministic_uuid(
            "observation", "artifact", norm_target, norm_path, artifact.sha256
        )
        digest_to_obs_uuids.setdefault(artifact.sha256, []).append(obs_uuid)
        observations.append(
            {
                "uuid": obs_uuid,
                "title": f"Artifact Evidence: {norm_path}",
                "description": (
                    f"Static {artifact.kind.value} artifact '{norm_path}' "
                    f"({artifact.size_bytes} bytes) bound to SHA-256 digest {artifact.sha256}."
                ),
                "methods": ["EXAMINE"],
                "types": ["artifact"],
                "collected": timestamp,
                "props": [
                    {"name": "artifact-kind", "value": artifact.kind.value},
                    {"name": "artifact-path", "value": norm_path},
                    {"name": "sha256", "value": artifact.sha256},
                    {"name": "size-bytes", "value": str(artifact.size_bytes)},
                ],
                "relevant-evidence": [
                    {
                        "href": norm_path,
                        "description": f"SHA-256: {artifact.sha256}",
                        "props": [
                            {"name": "sha256", "value": artifact.sha256},
                            {"name": "artifact-kind", "value": artifact.kind.value},
                            {"name": "size-bytes", "value": str(artifact.size_bytes)},
                        ],
                    }
                ],
            }
        )

    for edge in flow_edges:
        caps_sorted = sorted(c.value for c in edge.capabilities)
        edge_uuid = _deterministic_uuid(
            "observation",
            "flow-edge",
            norm_target,
            edge.src_server,
            edge.dst_server,
            edge.risk_class.value,
            ",".join(caps_sorted),
        )
        observations.append(
            {
                "uuid": edge_uuid,
                "title": f"Capability Flow: {edge.src_server} -> {edge.dst_server}",
                "description": edge.rationale
                or (
                    f"Cross-server capability flow ({', '.join(caps_sorted)}) "
                    f"with risk class '{edge.risk_class.value}'."
                ),
                "methods": ["EXAMINE"],
                "types": ["finding"],
                "collected": timestamp,
                "props": [
                    {"name": "src-server", "value": edge.src_server},
                    {"name": "dst-server", "value": edge.dst_server},
                    {"name": "risk-class", "value": edge.risk_class.value},
                    *[{"name": "capability", "value": cap} for cap in caps_sorted],
                ],
            }
        )

    # 2. Build reviewed-controls
    control_ids: set[str] = {a.control.control_id for a in assessments}
    for finding in findings:
        control_ids.update(finding.control_ids)
    sorted_control_ids = sorted(control_ids)

    if sorted_control_ids:
        control_selection: dict[str, Any] = {
            "description": "Regulatory and governance controls evaluated by mcpgov.",
            "include-controls": [{"control-id": cid} for cid in sorted_control_ids],
        }
    else:
        control_selection = {
            "description": "All applicable governance controls evaluated by mcpgov.",
            "include-all": {},
        }

    # 3. Build OSCAL findings for ControlAssessments and technical Findings
    oscal_findings: list[dict[str, Any]] = []

    for assessment in assessments:
        state, reason = _oscal_status_from_assessment(assessment.status)
        related_obs_uuids = sorted(
            {
                obs_uuid
                for digest in assessment.evidence_digests
                for obs_uuid in digest_to_obs_uuids.get(digest, ())
            }
        )
        finding_uuid = _deterministic_uuid(
            "finding",
            "assessment",
            norm_target,
            assessment.control.framework.value,
            assessment.control.control_id,
        )
        assessment_props: list[dict[str, str]] = [
            {"name": "entry-kind", "value": "control-assessment"},
            {"name": "framework", "value": assessment.control.framework.value},
            {"name": "control-id", "value": assessment.control.control_id},
            {"name": "obligation-type", "value": assessment.control.obligation_type.value},
            {"name": "assessment-status", "value": assessment.status.value},
        ]
        for fid in sorted(set(assessment.finding_ids)):
            assessment_props.append({"name": "finding-id", "value": fid})

        oscal_finding: dict[str, Any] = {
            "uuid": finding_uuid,
            "title": f"{assessment.control.control_id}: {assessment.control.title}",
            "description": assessment.rationale
            or (
                f"Control {assessment.control.control_id} "
                f"({assessment.control.framework.value}) evaluated as {assessment.status.value}."
            ),
            "target": {
                "type": "objective-id",
                "target-id": assessment.control.control_id,
                "status": {
                    "state": state,
                    "reason": reason,
                },
            },
            "props": assessment_props,
        }
        if related_obs_uuids:
            oscal_finding["related-observations"] = [
                {"observation-uuid": obs_uuid} for obs_uuid in related_obs_uuids
            ]
        oscal_findings.append(oscal_finding)

    for finding in findings:
        norm_path = _normalize_uri(finding.artifact_path)
        related_obs_uuids = sorted(
            {
                obs_uuid
                for digest in finding.evidence_digests
                for obs_uuid in digest_to_obs_uuids.get(digest, ())
            }
        )
        finding_uuid = _deterministic_uuid(
            "finding", "technical", norm_target, finding.finding_id, finding.rule_id
        )
        finding_props: list[dict[str, str]] = [
            {"name": "entry-kind", "value": "finding"},
            {"name": "finding-id", "value": finding.finding_id},
            {"name": "rule-id", "value": finding.rule_id},
            {"name": "severity", "value": finding.severity.value},
            {"name": "artifact-path", "value": norm_path},
        ]
        if finding.line is not None:
            finding_props.append({"name": "line", "value": str(finding.line)})
        if finding.server_name is not None:
            finding_props.append({"name": "server-name", "value": finding.server_name})
        for cap in sorted(c.value for c in finding.capabilities):
            finding_props.append({"name": "capability", "value": cap})
        for cid in sorted(set(finding.control_ids)):
            finding_props.append({"name": "control-id", "value": cid})
        if finding.remediation:
            finding_props.append({"name": "remediation", "value": finding.remediation})

        tech_finding: dict[str, Any] = {
            "uuid": finding_uuid,
            "title": finding.title,
            "description": finding.description,
            "target": {
                "type": "statement-id",
                "target-id": finding.rule_id,
                "status": {
                    "state": "not-satisfied",
                    "reason": "fail",
                },
            },
            "props": finding_props,
        }
        if related_obs_uuids:
            tech_finding["related-observations"] = [
                {"observation-uuid": obs_uuid} for obs_uuid in related_obs_uuids
            ]
        oscal_findings.append(tech_finding)

    doc_uuid = _deterministic_uuid(
        "assessment-results",
        norm_target,
        timestamp,
        bundle.schema_version,
        bundle.tool_version,
        ",".join(a.sha256 for a in artifacts),
    )
    result_uuid = _deterministic_uuid("result", norm_target, timestamp, doc_uuid)

    result_obj: dict[str, Any] = {
        "uuid": result_uuid,
        "title": f"Static Governance Audit of {norm_target}",
        "description": (
            f"mcpgov static audit of {norm_target}: {len(artifacts)} artifacts, "
            f"{len(bundle.servers)} MCP servers, {len(findings)} findings, "
            f"{len(assessments)} control assessments."
        ),
        "start": timestamp,
        "end": timestamp,
        "reviewed-controls": {
            "control-selections": [control_selection],
        },
        "observations": observations,
        "findings": oscal_findings,
    }

    return {
        "assessment-results": {
            "uuid": doc_uuid,
            "metadata": {
                "title": f"mcpgov Governance Assessment Results: {norm_target}",
                "last-modified": timestamp,
                "version": bundle.schema_version,
                "oscal-version": _OSCAL_VERSION,
                "props": [
                    {"name": "target-path", "value": norm_target},
                    {"name": "tool", "value": _TOOL_NAME},
                    {"name": "tool-version", "value": bundle.tool_version},
                ],
            },
            "import-ap": {
                "href": "#mcpgov-static-assessment-plan",
            },
            "results": [result_obj],
        }
    }


def to_oscal_component_definition(bundle: AuditBundle) -> dict[str, Any]:
    """Export an AuditBundle to a NIST OSCAL 1.1.2 component-definition dictionary."""
    timestamp = _iso_utc(bundle.generated_at)
    norm_target = _normalize_uri(bundle.target_path)
    artifacts = _sorted_artifacts(bundle)
    servers = _sorted_servers(bundle)
    assessments = _sorted_assessments(bundle)
    findings = _sorted_findings(bundle)

    findings_by_server: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.server_name is not None:
            findings_by_server.setdefault(finding.server_name, []).append(finding)

    assessments_by_framework: dict[str, list[ControlAssessment]] = {}
    for assessment in assessments:
        assessments_by_framework.setdefault(assessment.control.framework.value, []).append(
            assessment
        )

    components: list[dict[str, Any]] = []
    for server in servers:
        norm_loc = _normalize_uri(server.loc)
        comp_uuid = _deterministic_uuid("component", norm_target, server.name, norm_loc)
        caps_sorted = sorted(c.value for c in server.capabilities)
        env_sorted = sorted(server.env_keys)
        tools_sorted = sorted(server.tools)
        egress_sorted = sorted(server.egress_hosts)

        props: list[dict[str, str]] = [
            {"name": "loc", "value": norm_loc},
            {"name": "pinned", "value": "true" if server.pinned else "false"},
            {"name": "transport", "value": server.transport.value},
        ]
        if server.command is not None:
            props.append({"name": "command", "value": server.command})
        if server.args:
            props.append({"name": "args", "value": " ".join(server.args)})
        if server.url is not None:
            props.append({"name": "url", "value": server.url})
        if server.version_ref is not None:
            props.append({"name": "version-ref", "value": server.version_ref})
        for cap in caps_sorted:
            props.append({"name": "capability", "value": cap})
        for key in env_sorted:
            props.append({"name": "env-key", "value": key})
        for tool in tools_sorted:
            props.append({"name": "tool", "value": tool})
        for host in egress_sorted:
            props.append({"name": "egress-host", "value": host})
        for k in sorted(server.metadata):
            props.append({"name": f"meta:{k}", "value": server.metadata[k]})

        caps_summary = ", ".join(caps_sorted) if caps_sorted else "none"
        description = (
            f"MCP server '{server.name}' using {server.transport.value} transport "
            f"at '{norm_loc}' (pinned={str(server.pinned).lower()}; capabilities: {caps_summary})."
        )

        comp_obj: dict[str, Any] = {
            "uuid": comp_uuid,
            "type": "software",
            "title": server.name,
            "description": description,
            "purpose": f"MCP server ({server.transport.value}) configured at {norm_loc}",
            "props": props,
        }

        # Attach control-implementations for frameworks present in the bundle
        server_finding_ids = {f.finding_id for f in findings_by_server.get(server.name, ())}
        control_impls: list[dict[str, Any]] = []
        for framework_name in sorted(assessments_by_framework):
            fw_assessments = assessments_by_framework[framework_name]
            impl_uuid = _deterministic_uuid("control-implementation", comp_uuid, framework_name)
            implemented_reqs: list[dict[str, Any]] = []
            for assessment in fw_assessments:
                req_uuid = _deterministic_uuid(
                    "implemented-requirement",
                    comp_uuid,
                    framework_name,
                    assessment.control.control_id,
                )
                linked_for_server = sorted(
                    fid for fid in assessment.finding_ids if fid in server_finding_ids
                )
                req_desc = assessment.rationale or (
                    f"{assessment.control.title} ({assessment.status.value})"
                )
                if linked_for_server:
                    req_desc = f"{req_desc} [Server findings: {', '.join(linked_for_server)}]"
                implemented_reqs.append(
                    {
                        "uuid": req_uuid,
                        "control-id": assessment.control.control_id,
                        "description": req_desc,
                        "props": [
                            {"name": "assessment-status", "value": assessment.status.value},
                            {
                                "name": "obligation-type",
                                "value": assessment.control.obligation_type.value,
                            },
                        ],
                    }
                )
            control_impls.append(
                {
                    "uuid": impl_uuid,
                    "source": f"urn:mcpgov:framework:{framework_name}",
                    "description": (
                        f"{framework_name} control mapping for MCP server '{server.name}'."
                    ),
                    "implemented-requirements": implemented_reqs,
                }
            )

        if control_impls:
            comp_obj["control-implementations"] = control_impls

        components.append(comp_obj)

    doc_uuid = _deterministic_uuid(
        "component-definition",
        norm_target,
        timestamp,
        bundle.schema_version,
        bundle.tool_version,
        ",".join(s.name for s in servers),
        ",".join(a.sha256 for a in artifacts),
    )

    metadata_props: list[dict[str, str]] = [
        {"name": "target-path", "value": norm_target},
        {"name": "tool", "value": _TOOL_NAME},
        {"name": "tool-version", "value": bundle.tool_version},
    ]
    for artifact in artifacts:
        metadata_props.append(
            {
                "name": "artifact-sha256",
                "value": artifact.sha256,
                "remarks": _normalize_uri(artifact.path),
            }
        )

    return {
        "component-definition": {
            "uuid": doc_uuid,
            "metadata": {
                "title": f"mcpgov MCP Component Definition: {norm_target}",
                "last-modified": timestamp,
                "version": bundle.schema_version,
                "oscal-version": _OSCAL_VERSION,
                "props": metadata_props,
            },
            "components": components,
        }
    }


_FRAMEWORK_NAMES: dict[Framework, str] = {
    Framework.EU_AI_ACT: "EU AI Act",
    Framework.ISO_42001: "ISO/IEC 42001",
    Framework.NIST_AI_RMF: "NIST AI RMF",
    Framework.NIST_AI_600_1: "NIST AI 600-1",
}


def _md_table(header: Sequence[str], rows: Iterable[Sequence[str]], if_empty: str) -> list[str]:
    """Return a Markdown table, or one sentence when there are no rows."""
    body = ["| " + " | ".join(_escape_md_cell(cell) for cell in row) + " |" for row in rows]
    if not body:
        return [if_empty, ""]
    top = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    return [*top, *body, ""]


def to_annex_iv_markdown(bundle: AuditBundle) -> str:
    """Export an AuditBundle as draft input for the EU AI Act Annex IV documentation."""
    artifacts = _sorted_artifacts(bundle)
    servers = _sorted_servers(bundle)
    findings = _sorted_findings(bundle)
    assessments = _sorted_assessments(bundle)

    def names(values: Iterable[str]) -> str:
        return ", ".join(sorted(values)) or "none"

    def counts(values: Iterable[StrEnum], order: Iterable[StrEnum]) -> str:
        found = Counter(values)
        return ", ".join(f"{found[v]} `{v.value}`" for v in order if found[v]) or "none"

    def version(server: McpServerSpec) -> str:
        if server.pinned:
            return server.version_ref or "fixed"
        return f"not fixed ({server.version_ref})" if server.version_ref else "not fixed"

    def endpoint(server: McpServerSpec) -> str:
        return server.url or " ".join([server.command or "", *server.args]).strip() or "n/a"

    def place(finding: Finding) -> str:
        path = _normalize_uri(finding.artifact_path)
        return f"`{path}:{finding.line}`" if finding.line is not None else f"`{path}`"

    severities = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    lines = [
        "# Draft input for EU AI Act Annex IV technical documentation",
        "",
        (
            "This draft holds only what mcpgov can read from configuration files and code. "
            "It covers points 1, 2, 3, 5 and 7 of Annex IV in part, and nothing of points "
            "4, 6, 8 and 9. It does not say that the system complies."
        ),
        "",
        f"- **Folder:** `{_normalize_uri(bundle.target_path)}`",
        f"- **Date (UTC):** {_iso_utc(bundle.generated_at)}",
        f"- **Made with:** {_TOOL_NAME} {bundle.tool_version}",
        f"- **Files read:** {len(artifacts)}",
        f"- **MCP servers:** {len(servers)}",
        f"- **Findings:** {counts((f.severity for f in findings), severities)}",
        f"- **Controls:** {counts((a.status for a in assessments), AssessmentStatus)}",
        "",
        "## 1. General description of the system (Annex IV, point 1)",
        "",
        *_md_table(
            ("Server", "Connection", "Version", "Can do", "Tools found", "Defined in"),
            (
                (
                    server.name,
                    server.transport.value,
                    version(server),
                    names(c.value for c in server.capabilities),
                    names(server.tools),
                    f"`{_normalize_uri(server.loc)}`",
                )
                for server in servers
            ),
            "No MCP servers were discovered.",
        ),
        "## 2. Architecture, components and capability flows (Annex IV, point 2)",
        "",
        *_md_table(
            ("Server", "Command or address", "Environment variables", "Hosts"),
            (
                (
                    server.name,
                    f"`{endpoint(server)}`",
                    names(server.env_keys),
                    names(server.egress_hosts),
                )
                for server in servers
            ),
            "No components were recorded.",
        ),
        "What one server can cause through another:",
        "",
        *_md_table(
            ("From", "To", "Risk", "Why"),
            (
                (e.src_server, e.dst_server, e.risk_class.value, e.rationale or "—")
                for e in _sorted_flow_edges(bundle)
            ),
            "Nothing was found.",
        ),
        "## 3. Files read and their digests (Annex IV, point 1(c))",
        "",
        *_md_table(
            ("File", "Kind", "Bytes", "SHA-256"),
            (
                (f"`{_normalize_uri(a.path)}`", a.kind.value, str(a.size_bytes), f"`{a.sha256}`")
                for a in artifacts
            ),
            "No files were read.",
        ),
        "## 4. Findings, as input for risk management (Annex IV, point 5)",
        "",
        *_md_table(
            ("Severity", "Finding", "Server", "Where", "Problem"),
            (
                (f.severity.value, f.finding_id, f.server_name or "—", place(f), f.description)
                for f in sorted(findings, key=lambda f: _SEVERITY_RANK[f.severity])
            ),
            "No findings.",
        ),
        "What to do about each rule:",
        "",
        *_md_table(
            ("Rule", "What to do"),
            sorted({(f.rule_id, f.remediation) for f in findings if f.remediation}),
            "Nothing.",
        ),
        "## 5. Status of controls (Annex IV, point 7)",
        "",
        (
            "`open` means that at least one finding belongs to the control. `no_findings` and "
            "`needs_review` do not mean that the control is met. A person must decide."
        ),
        "",
        *_md_table(
            ("Framework", "Control", "Title", "Status", "Reason"),
            (
                (
                    _FRAMEWORK_NAMES[a.control.framework],
                    a.control.control_id,
                    a.control.title,
                    f"`{a.status.value}`",
                    a.rationale or "—",
                )
                for a in assessments
            ),
            "No controls were assessed.",
        ),
        "## 6. Human oversight and logs (Annex IV, points 2(e) and 3)",
        "",
        "- **Servers with signs of an approval step:** "
        + names(f"`{s.name}`" for s in servers if Capability.HUMAN_APPROVAL in s.capabilities),
        "- **Servers with signs of a log:** "
        + names(f"`{s.name}`" for s in servers if Capability.AUDIT_LOG in s.capabilities),
        "",
    ]
    return "\n".join(lines)


def to_json(bundle: AuditBundle) -> dict[str, Any]:
    """Export an AuditBundle to a canonical, deterministic JSON-serializable dict."""
    artifacts = [
        {
            "kind": artifact.kind.value,
            "path": artifact.path,
            "sha256": artifact.sha256,
            "size_bytes": artifact.size_bytes,
        }
        for artifact in _sorted_artifacts(bundle)
    ]

    servers = [
        {
            "args": list(server.args),
            "capabilities": sorted(c.value for c in server.capabilities),
            "command": server.command,
            "egress_hosts": sorted(server.egress_hosts),
            "env_keys": sorted(server.env_keys),
            "loc": server.loc,
            "metadata": {k: server.metadata[k] for k in sorted(server.metadata)},
            "name": server.name,
            "pinned": server.pinned,
            "tools": list(server.tools),
            "transport": server.transport.value,
            "url": server.url,
            "version_ref": server.version_ref,
        }
        for server in _sorted_servers(bundle)
    ]

    flow_edges = [
        {
            "capabilities": sorted(c.value for c in edge.capabilities),
            "dst_server": edge.dst_server,
            "rationale": edge.rationale,
            "risk_class": edge.risk_class.value,
            "src_server": edge.src_server,
        }
        for edge in _sorted_flow_edges(bundle)
    ]

    findings = [
        {
            "artifact_path": finding.artifact_path,
            "capabilities": sorted(c.value for c in finding.capabilities),
            "control_ids": sorted(finding.control_ids),
            "description": finding.description,
            "evidence_digests": sorted(finding.evidence_digests),
            "finding_id": finding.finding_id,
            "line": finding.line,
            "metadata": {k: finding.metadata[k] for k in sorted(finding.metadata)},
            "remediation": finding.remediation,
            "rule_id": finding.rule_id,
            "server_name": finding.server_name,
            "severity": finding.severity.value,
            "title": finding.title,
        }
        for finding in _sorted_findings(bundle)
    ]

    assessments = [
        {
            "control": {
                "control_id": assessment.control.control_id,
                "framework": assessment.control.framework.value,
                "obligation_type": assessment.control.obligation_type.value,
                "title": assessment.control.title,
            },
            "evidence_digests": sorted(assessment.evidence_digests),
            "finding_ids": sorted(assessment.finding_ids),
            "rationale": assessment.rationale,
            "status": assessment.status.value,
        }
        for assessment in _sorted_assessments(bundle)
    ]

    client_profiles = [
        profile.model_dump(mode="json") for profile in _sorted_client_profiles(bundle)
    ]

    return {
        "artifacts": artifacts,
        "assessments": assessments,
        "client_profiles": client_profiles,
        "findings": findings,
        "flow_edges": flow_edges,
        "generated_at": _iso_utc(bundle.generated_at),
        "metadata": {k: bundle.metadata[k] for k in sorted(bundle.metadata)},
        "schema_version": bundle.schema_version,
        "servers": servers,
        "target_path": bundle.target_path,
        "tool_version": bundle.tool_version,
    }
