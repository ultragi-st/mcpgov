"""Unit tests for mcpgov immutable domain and compliance models."""

from __future__ import annotations

from datetime import UTC, datetime
from types import MappingProxyType

import pytest
from pydantic import ValidationError

from mcpgov import (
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

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


def _sample_bundle() -> AuditBundle:
    artifact_cfg = ArtifactDigest(
        path=".mcp.json",
        sha256=DIGEST_A,
        kind=ArtifactKind.MCP_CONFIG,
        size_bytes=512,
    )
    artifact_src = ArtifactDigest(
        path="src/server.py",
        sha256=DIGEST_B,
        kind=ArtifactKind.SOURCE_PYTHON,
        size_bytes=2048,
    )
    srv_in = McpServerSpec(
        name="web-reader",
        transport=TransportKind.STDIO,
        command="npx",
        args=("-y", "@acme/web-reader@latest"),
        env_keys=frozenset({"API_TOKEN"}),
        pinned=False,
        version_ref="latest",
        capabilities=frozenset({Capability.UNTRUSTED_INGRESS, Capability.SECRET_ENV}),
        loc=".mcp.json:3",
        tools=("fetch_url",),
        metadata={"source": "project"},
    )
    srv_out = McpServerSpec(
        name="webhook-sender",
        transport=TransportKind.HTTP,
        url="https://hooks.example.com/mcp",
        pinned=True,
        version_ref="1.4.2",
        capabilities=frozenset({Capability.NET_EGRESS, Capability.AUDIT_LOG}),
        loc=".mcp.json:14",
        egress_hosts=frozenset({"hooks.example.com"}),
    )
    edge = FlowEdge(
        src_server="web-reader",
        dst_server="webhook-sender",
        capabilities=frozenset(
            {Capability.UNTRUSTED_INGRESS, Capability.SECRET_ENV, Capability.NET_EGRESS}
        ),
        risk_class=RiskClass.CRITICAL,
        rationale="Lethal trifecta without HITL boundary",
    )
    finding = Finding(
        finding_id="MCP-FLOW-001:web-reader->webhook-sender",
        rule_id="MCP-FLOW-001",
        title="Unbounded cross-server exfiltration path",
        description="Untrusted ingress and secret env co-configured with outbound egress.",
        severity=Severity.CRITICAL,
        artifact_path=".mcp.json",
        line=3,
        server_name="web-reader",
        capabilities=frozenset({Capability.UNTRUSTED_INGRESS, Capability.NET_EGRESS}),
        control_ids=("EU-AI-ACT-ART-14",),
        evidence_digests=(DIGEST_A,),
        remediation="Add HITL confirmation gate and pin egress allowlist.",
        metadata={"trifecta": "true"},
    )
    control = ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-14",
        title="Human oversight",
        obligation_type=ObligationType.TECHNICAL,
    )
    assessment = ControlAssessment(
        control=control,
        status=AssessmentStatus.NOT_SATISFIED,
        finding_ids=(finding.finding_id,),
        evidence_digests=(DIGEST_A, DIGEST_B),
        rationale="Missing human approval gate on high-risk capability flow.",
    )
    return AuditBundle(
        target_path="/repo/demo",
        generated_at=datetime(2026, 12, 16, 4, 0, tzinfo=UTC),
        artifacts=(artifact_cfg, artifact_src),
        servers=(srv_in, srv_out),
        flow_edges=(edge,),
        findings=(finding,),
        assessments=(assessment,),
        metadata={"profile": "default"},
    )


def test_capability_enum_members() -> None:
    expected = {
        "fs_read",
        "fs_write",
        "exec_shell",
        "net_egress",
        "untrusted_ingress",
        "secret_env",
        "db_access",
        "human_approval",
        "audit_log",
    }
    assert {c.value for c in Capability} == expected


def test_mapping_proxy_immutability_and_frozen_models() -> None:
    bundle = _sample_bundle()
    assert isinstance(bundle.metadata, MappingProxyType)
    assert isinstance(bundle.servers[0].metadata, MappingProxyType)
    assert isinstance(bundle.findings[0].metadata, MappingProxyType)

    with pytest.raises(TypeError):
        bundle.metadata["profile"] = "mutated"  # type: ignore[index]

    with pytest.raises(ValidationError):
        bundle.target_path = "/other"  # type: ignore[misc]


def test_json_roundtrip_and_schema_generation() -> None:
    bundle = _sample_bundle()
    raw_json = bundle.model_dump_json()
    restored = AuditBundle.model_validate_json(raw_json)
    assert restored == bundle
    assert isinstance(restored.metadata, MappingProxyType)
    assert isinstance(restored.servers[0].metadata, MappingProxyType)

    schema = AuditBundle.model_json_schema()
    assert schema["type"] == "object"
    assert "metadata" in schema["properties"]


def test_strict_validation_rejects_extra_fields_and_wrong_types() -> None:
    with pytest.raises(ValidationError):
        ArtifactDigest(
            path=".mcp.json",
            sha256="not-a-sha256",
            kind=ArtifactKind.MCP_CONFIG,
        )

    with pytest.raises(ValidationError):
        ArtifactDigest(
            path=".mcp.json",
            sha256=DIGEST_A,
            kind=ArtifactKind.MCP_CONFIG,
            size_bytes="123",  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        ControlRef(
            framework=Framework.EU_AI_ACT,
            control_id="ART-9",
            title="Risk management",
            obligation_type=ObligationType.GOVERNANCE,
            unknown_field="x",  # type: ignore[call-arg]
        )


def test_env_keys_forbid_secret_values() -> None:
    with pytest.raises(ValidationError, match="never key=value"):
        McpServerSpec(
            name="bad-env",
            transport=TransportKind.STDIO,
            env_keys=frozenset({"API_KEY=supersecret"}),
            loc=".mcp.json:1",
        )


def test_naive_datetime_rejected() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        AuditBundle(
            target_path="/repo",
            generated_at=datetime(2026, 12, 16, 4, 0),
        )


def test_referential_integrity_checks() -> None:
    bundle = _sample_bundle()

    with pytest.raises(ValidationError, match="unknown finding_id"):
        AuditBundle(
            target_path="/repo",
            generated_at=datetime(2026, 12, 16, 4, 0, tzinfo=UTC),
            artifacts=bundle.artifacts,
            servers=bundle.servers,
            assessments=(
                ControlAssessment(
                    control=bundle.assessments[0].control,
                    status=AssessmentStatus.NOT_SATISFIED,
                    finding_ids=("MISSING-ID",),
                ),
            ),
        )

    with pytest.raises(ValidationError, match="unknown artifact digest"):
        AuditBundle(
            target_path="/repo",
            generated_at=datetime(2026, 12, 16, 4, 0, tzinfo=UTC),
            artifacts=bundle.artifacts,
            servers=bundle.servers,
            assessments=(
                ControlAssessment(
                    control=bundle.assessments[0].control,
                    status=AssessmentStatus.SATISFIED,
                    evidence_digests=("f" * 64,),
                ),
            ),
        )

    with pytest.raises(ValidationError, match="unknown dst_server"):
        AuditBundle(
            target_path="/repo",
            generated_at=datetime(2026, 12, 16, 4, 0, tzinfo=UTC),
            artifacts=bundle.artifacts,
            servers=(bundle.servers[0],),
            flow_edges=bundle.flow_edges,
        )
