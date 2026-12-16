"""Deterministic compliance and evidence exporters for mcpgov."""

from __future__ import annotations

import hashlib
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from mcpgov.models import (
    ArtifactDigest,
    AssessmentStatus,
    AuditBundle,
    Capability,
    ControlAssessment,
    Finding,
    FlowEdge,
    McpServerSpec,
    Severity,
)

__all__ = [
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
_TOOL_INFO_URI = "https://github.com/mcpgov/mcpgov"
_UUID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://mcpgov.dev/ns/oscal/v1")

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
    """Map mcpgov AssessmentStatus to OSCAL 1.1.2 (state, reason)."""
    if status is AssessmentStatus.SATISFIED:
        return ("satisfied", "pass")
    if status is AssessmentStatus.NOT_SATISFIED:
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
        rule_tags: set[str] = set()
        rule_controls: set[str] = set()
        remediations: list[str] = []
        for item in group:
            rule_tags.update(_finding_tags(item, control_frameworks))
            rule_controls.update(item.control_ids)
            if item.remediation and item.remediation not in remediations:
                remediations.append(item.remediation)

        rule_obj: dict[str, Any] = {
            "id": rule_id,
            "name": rep.title,
            "shortDescription": {"text": rep.title},
            "fullDescription": {"text": rep.description},
            "defaultConfiguration": {
                "level": _SEVERITY_TO_SARIF_LEVEL[rep.severity],
            },
            "properties": {
                "controls": sorted(rule_controls),
                "precision": "high",
                "security-severity": _SEVERITY_TO_SECURITY_SCORE[rep.severity],
                "tags": sorted(rule_tags),
            },
        }
        if remediations:
            rule_obj["help"] = {"text": " ".join(sorted(remediations))}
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
            impl_uuid = _deterministic_uuid(
                "control-implementation", comp_uuid, framework_name
            )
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


def to_annex_iv_markdown(bundle: AuditBundle) -> str:
    """Export an AuditBundle to EU AI Act Annex IV technical documentation Markdown."""
    timestamp = _iso_utc(bundle.generated_at)
    norm_target = _normalize_uri(bundle.target_path)
    artifacts = _sorted_artifacts(bundle)
    servers = _sorted_servers(bundle)
    flow_edges = _sorted_flow_edges(bundle)
    findings = _sorted_findings(bundle)
    assessments = _sorted_assessments(bundle)

    severity_counts = Counter(f.severity for f in findings)
    status_counts = Counter(a.status for a in assessments)

    lines: list[str] = [
        "# EU AI Act Annex IV Technical Documentation",
        "",
        "## Document Metadata",
        "",
        f"- **Target System:** `{norm_target}`",
        f"- **Generated At (UTC):** `{timestamp}`",
        f"- **Tool:** `{_TOOL_NAME}` v`{bundle.tool_version}`",
        f"- **Bundle Schema Version:** `{bundle.schema_version}`",
        f"- **Artifacts Inspected:** {len(artifacts)}",
        f"- **MCP Servers Discovered:** {len(servers)}",
        f"- **Cross-Server Capability Flows:** {len(flow_edges)}",
        f"- **Static Findings:** {len(findings)}",
        f"- **Control Assessments:** {len(assessments)}",
        "",
    ]

    if bundle.metadata:
        lines.append("### Bundle Metadata")
        lines.append("")
        for key in sorted(bundle.metadata):
            lines.append(f"- **{key}:** `{bundle.metadata[key]}`")
        lines.append("")

    # Section 1: General Description (Annex IV, para 1)
    lines.extend(
        [
            "## 1. General Description of the System (Annex IV, Section 1)",
            "",
            (
                "This document provides deterministic, offline static governance evidence "
                f"for the MCP/agentic system located at `{norm_target}`."
            ),
            "",
        ]
    )

    if servers:
        lines.extend(
            [
                "| Server | Transport | Pinned | Version Ref | Capabilities | Tools | Location |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for server in servers:
            caps = ", ".join(sorted(c.value for c in server.capabilities)) or "none"
            tools = ", ".join(sorted(server.tools)) or "none"
            ver = server.version_ref or "unpinned"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_md_cell(server.name),
                        _escape_md_cell(server.transport.value),
                        "yes" if server.pinned else "no",
                        _escape_md_cell(ver),
                        _escape_md_cell(caps),
                        _escape_md_cell(tools),
                        f"`{_escape_md_cell(_normalize_uri(server.loc))}`",
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(["No MCP servers were discovered in the target system.", ""])

    # Section 2: System Architecture, Components & Capability Flows (Annex IV, para 2)
    lines.extend(
        [
            "## 2. Architecture, Components & Capability Flows (Annex IV, Section 2)",
            "",
            "### 2.1 Component Exposure & Environment Boundaries",
            "",
        ]
    )
    if servers:
        lines.extend(
            [
                "| Server | Command / URL | Env Keys | Egress Hosts |",
                "| --- | --- | --- | --- |",
            ]
        )
        for server in servers:
            endpoint = server.url or (
                " ".join([server.command, *server.args]) if server.command else "n/a"
            )
            env_keys = ", ".join(sorted(server.env_keys)) or "none"
            egress = ", ".join(sorted(server.egress_hosts)) or "none"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_md_cell(server.name),
                        f"`{_escape_md_cell(endpoint)}`",
                        _escape_md_cell(env_keys),
                        _escape_md_cell(egress),
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(["No component boundaries recorded.", ""])

    lines.extend(["### 2.2 Cross-Server Capability Flow Graph", ""])
    if flow_edges:
        lines.extend(
            [
                "| Source Server | Destination Server | Capabilities | Risk Class | Rationale |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for edge in flow_edges:
            caps = ", ".join(sorted(c.value for c in edge.capabilities))
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_md_cell(edge.src_server),
                        _escape_md_cell(edge.dst_server),
                        _escape_md_cell(caps),
                        _escape_md_cell(edge.risk_class.value),
                        _escape_md_cell(edge.rationale or "—"),
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(["No cross-server capability flow edges detected.", ""])

    # Section 3: Evidence & Tamper-Evident Artifact Manifest (Annex IV, para 3)
    lines.extend(
        [
            "## 3. Tamper-Evident Artifact Manifest (Annex IV, Section 3)",
            "",
        ]
    )
    if artifacts:
        lines.extend(
            [
                "| Path | Kind | Size (bytes) | SHA-256 |",
                "| --- | --- | ---: | --- |",
            ]
        )
        for artifact in artifacts:
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_escape_md_cell(_normalize_uri(artifact.path))}`",
                        _escape_md_cell(artifact.kind.value),
                        str(artifact.size_bytes),
                        f"`{artifact.sha256}`",
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(["No artifacts recorded.", ""])

    # Section 4: Risk Management & Static Analysis Findings (Annex IV, para 5)
    lines.extend(
        [
            "## 4. Risk Management & Static Analysis Findings (Annex IV, Section 5)",
            "",
            (
                "**Severity Summary:** "
                f"critical={severity_counts[Severity.CRITICAL]}, "
                f"high={severity_counts[Severity.HIGH]}, "
                f"medium={severity_counts[Severity.MEDIUM]}, "
                f"low={severity_counts[Severity.LOW]}, "
                f"info={severity_counts[Severity.INFO]}"
            ),
            "",
        ]
    )
    if findings:
        lines.extend(
            [
                (
                    "| Finding ID | Rule ID | Severity | Location | Server | Controls | "
                    "Description | Remediation |"
                ),
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for finding in findings:
            loc = _normalize_uri(finding.artifact_path)
            if finding.line is not None:
                loc = f"{loc}:{finding.line}"
            controls = ", ".join(sorted(set(finding.control_ids))) or "—"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_md_cell(finding.finding_id),
                        _escape_md_cell(finding.rule_id),
                        _escape_md_cell(finding.severity.value),
                        f"`{_escape_md_cell(loc)}`",
                        _escape_md_cell(finding.server_name or "—"),
                        _escape_md_cell(controls),
                        _escape_md_cell(finding.description),
                        _escape_md_cell(finding.remediation or "—"),
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(["No static analysis findings detected.", ""])

    # Section 5: Regulatory Control Assessments (Annex IV, para 6)
    lines.extend(
        [
            "## 5. Regulatory Control Assessments (Annex IV, Section 6)",
            "",
            (
                "**Assessment Summary:** "
                f"satisfied={status_counts[AssessmentStatus.SATISFIED]}, "
                f"not_satisfied={status_counts[AssessmentStatus.NOT_SATISFIED]}, "
                f"needs_review={status_counts[AssessmentStatus.NEEDS_REVIEW]}, "
                f"not_applicable={status_counts[AssessmentStatus.NOT_APPLICABLE]}"
            ),
            "",
        ]
    )
    if assessments:
        lines.extend(
            [
                "| Framework | Control ID | Title | Obligation | Status | Findings | Rationale |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for assessment in assessments:
            fids = ", ".join(sorted(set(assessment.finding_ids))) or "—"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_md_cell(assessment.control.framework.value),
                        _escape_md_cell(assessment.control.control_id),
                        _escape_md_cell(assessment.control.title),
                        _escape_md_cell(assessment.control.obligation_type.value),
                        _escape_md_cell(assessment.status.value),
                        _escape_md_cell(fids),
                        _escape_md_cell(assessment.rationale or "—"),
                    ]
                )
                + " |"
            )
        lines.append("")
    else:
        lines.extend(["No regulatory control assessments recorded.", ""])

    # Section 6: Human Oversight, Logging & Post-Market Monitoring (Annex IV, para 4 & 8)
    human_approval_servers = sorted(
        s.name for s in servers if Capability.HUMAN_APPROVAL in s.capabilities
    )
    audit_log_servers = sorted(s.name for s in servers if Capability.AUDIT_LOG in s.capabilities)
    lines.extend(
        [
            "## 6. Human Oversight & Logging Readiness (Annex IV, Sections 4 & 8)",
            "",
            (
                "- **Servers with Human Approval Controls (`human_approval`):** "
                + (", ".join(f"`{name}`" for name in human_approval_servers) or "none")
            ),
            (
                "- **Servers with Audit Logging (`audit_log`):** "
                + (", ".join(f"`{name}`" for name in audit_log_servers) or "none")
            ),
            "",
        ]
    )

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

    return {
        "artifacts": artifacts,
        "assessments": assessments,
        "findings": findings,
        "flow_edges": flow_edges,
        "generated_at": _iso_utc(bundle.generated_at),
        "metadata": {k: bundle.metadata[k] for k in sorted(bundle.metadata)},
        "schema_version": bundle.schema_version,
        "servers": servers,
        "target_path": bundle.target_path,
        "tool_version": bundle.tool_version,
    }
