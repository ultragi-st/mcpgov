"""Tests for deterministic mcpgov exporters."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta, timezone

from mcpgov.export import (
    to_annex_iv_markdown,
    to_json,
    to_oscal_assessment_results,
    to_oscal_component_definition,
    to_sarif,
)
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

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64


def _make_sample_bundle(*, reverse_order: bool = False, tz_offset_hours: int = 0) -> AuditBundle:
    tz = timezone(timedelta(hours=tz_offset_hours)) if tz_offset_hours else UTC
    generated_at = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC).astimezone(tz)

    artifacts = [
        ArtifactDigest(
            path="config\\mcp.json",
            sha256=DIGEST_A,
            kind=ArtifactKind.MCP_CONFIG,
            size_bytes=512,
        ),
        ArtifactDigest(
            path="src/server.py",
            sha256=DIGEST_B,
            kind=ArtifactKind.SOURCE_PYTHON,
            size_bytes=2048,
        ),
        ArtifactDigest(
            path="docs/policy.md",
            sha256=DIGEST_C,
            kind=ArtifactKind.POLICY,
            size_bytes=1024,
        ),
    ]

    servers = [
        McpServerSpec(
            name="shell-runner",
            transport=TransportKind.STDIO,
            command="npx",
            args=("-y", "@acme/shell-mcp"),
            env_keys=frozenset({"API_TOKEN", "AWS_SECRET_ACCESS_KEY"}),
            pinned=False,
            capabilities=frozenset(
                {Capability.EXEC_SHELL, Capability.SECRET_ENV, Capability.FS_WRITE}
            ),
            loc="config\\mcp.json",
            tools=("run_cmd", "write_file"),
            metadata={"owner": "platform", "env": "prod"},
        ),
        McpServerSpec(
            name="web-fetcher",
            transport=TransportKind.STREAMABLE_HTTP,
            url="https://mcp.example.com/sse",
            pinned=True,
            version_ref="1.4.2",
            capabilities=frozenset(
                {
                    Capability.UNTRUSTED_INGRESS,
                    Capability.NET_EGRESS,
                    Capability.AUDIT_LOG,
                    Capability.HUMAN_APPROVAL,
                }
            ),
            loc="config\\mcp.json",
            tools=("fetch_url",),
            egress_hosts=frozenset({"api.example.com", "cdn.example.com"}),
        ),
    ]

    flow_edges = [
        FlowEdge(
            src_server="web-fetcher",
            dst_server="shell-runner",
            capabilities=frozenset(
                {Capability.UNTRUSTED_INGRESS, Capability.EXEC_SHELL, Capability.SECRET_ENV}
            ),
            risk_class=RiskClass.CRITICAL,
            rationale="Untrusted web ingress reaches unpinned shell execution with secrets.",
        ),
    ]

    findings = [
        Finding(
            finding_id="F-001",
            rule_id="MCP-TRIFECTA-001",
            title="Lethal trifecta cross-server path",
            description="Untrusted ingress can trigger shell execution with secret env vars.",
            severity=Severity.CRITICAL,
            artifact_path="config\\mcp.json",
            line=14,
            server_name="shell-runner",
            capabilities=frozenset(
                {Capability.UNTRUSTED_INGRESS, Capability.EXEC_SHELL, Capability.SECRET_ENV}
            ),
            control_ids=("EU-AI-ACT-ART-9", "NIST-AI-RMF-MANAGE-1.1"),
            evidence_digests=(DIGEST_A, DIGEST_B),
            remediation="Require human approval and isolate shell-runner from untrusted ingress.",
            metadata={"vector": "cross-server"},
        ),
        Finding(
            finding_id="F-002",
            rule_id="MCP-PIN-001",
            title="Unpinned MCP server package",
            description="Server shell-runner uses npx without a pinned version.",
            severity=Severity.MEDIUM,
            artifact_path="config\\mcp.json",
            line=18,
            server_name="shell-runner",
            capabilities=frozenset({Capability.EXEC_SHELL}),
            control_ids=("ISO-42001-A.6.2",),
            evidence_digests=(DIGEST_A,),
            remediation="Pin @acme/shell-mcp to an exact version and lockfile hash.",
        ),
        Finding(
            finding_id="F-003",
            rule_id="MCP-DOC-001",
            title="Informational policy note",
            description="Policy document verified for baseline metadata.",
            severity=Severity.INFO,
            artifact_path="docs/policy.md",
            line=None,
            control_ids=("EU-AI-ACT-ART-11",),
            evidence_digests=(DIGEST_C,),
        ),
    ]

    assessments = [
        ControlAssessment(
            control=ControlRef(
                framework=Framework.EU_AI_ACT,
                control_id="EU-AI-ACT-ART-9",
                title="Risk Management System",
                obligation_type=ObligationType.GOVERNANCE,
            ),
            status=AssessmentStatus.OPEN,
            finding_ids=("F-001",),
            evidence_digests=(DIGEST_A, DIGEST_B),
            rationale="Critical cross-server lethal trifecta path remains unmitigated.",
        ),
        ControlAssessment(
            control=ControlRef(
                framework=Framework.EU_AI_ACT,
                control_id="EU-AI-ACT-ART-11",
                title="Technical Documentation",
                obligation_type=ObligationType.DOCUMENTATION,
            ),
            status=AssessmentStatus.NO_FINDINGS,
            finding_ids=("F-003",),
            evidence_digests=(DIGEST_C,),
            rationale="Static technical documentation and artifact digests are complete.",
        ),
        ControlAssessment(
            control=ControlRef(
                framework=Framework.ISO_42001,
                control_id="ISO-42001-A.6.2",
                title="AI System Supply Chain Pinning",
                obligation_type=ObligationType.TECHNICAL,
            ),
            status=AssessmentStatus.NEEDS_REVIEW,
            finding_ids=("F-002",),
            evidence_digests=(DIGEST_A,),
            rationale="Unpinned npx server requires release engineering review.",
        ),
        ControlAssessment(
            control=ControlRef(
                framework=Framework.NIST_AI_600_1,
                control_id="NIST-GAI-2.1",
                title="Training Data Provenance",
                obligation_type=ObligationType.PROCEDURAL,
            ),
            status=AssessmentStatus.NOT_APPLICABLE,
            rationale="No model training performed in this MCP configuration.",
        ),
    ]

    if reverse_order:
        artifacts.reverse()
        servers.reverse()
        flow_edges.reverse()
        findings.reverse()
        assessments.reverse()

    return AuditBundle(
        target_path="repo\\demo-agent",
        generated_at=generated_at,
        artifacts=tuple(artifacts),
        servers=tuple(servers),
        flow_edges=tuple(flow_edges),
        findings=tuple(findings),
        assessments=tuple(assessments),
        metadata={"commit": "deadbeef", "branch": "main"},
    )


def _make_empty_bundle() -> AuditBundle:
    return AuditBundle(
        target_path="empty-repo",
        generated_at=datetime(2026, 5, 1, 0, 0, 0, tzinfo=UTC),
    )


def _assert_uuid5(value: str) -> None:
    parsed = uuid.UUID(value)
    assert parsed.version == 5
    assert str(parsed) == value


def test_to_sarif_structure_rules_tags_and_fingerprints() -> None:
    bundle = _make_sample_bundle()
    sarif = to_sarif(bundle)

    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "mcpgov"
    assert driver["version"] == bundle.tool_version

    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == ["MCP-DOC-001", "MCP-PIN-001", "MCP-TRIFECTA-001"]

    trifecta_rule = driver["rules"][2]
    assert trifecta_rule["defaultConfiguration"]["level"] == "error"
    assert trifecta_rule["properties"]["security-severity"] == "9.5"
    assert "framework:eu_ai_act" in trifecta_rule["properties"]["tags"]
    assert "control:EU-AI-ACT-ART-9" in trifecta_rule["properties"]["tags"]
    assert "capability:exec_shell" in trifecta_rule["properties"]["tags"]
    assert "help" in trifecta_rule

    # Artifacts have sha-256 and normalized POSIX URIs
    artifact_uris = [a["location"]["uri"] for a in run["artifacts"]]
    assert artifact_uris == ["config/mcp.json", "docs/policy.md", "src/server.py"]
    assert run["artifacts"][0]["hashes"]["sha-256"] == DIGEST_A

    # Results reference valid ruleIndex and carry stable partialFingerprints
    assert len(run["results"]) == 3
    by_rule = {res["ruleId"]: res for res in run["results"]}
    assert by_rule["MCP-TRIFECTA-001"]["level"] == "error"
    assert by_rule["MCP-PIN-001"]["level"] == "warning"
    assert by_rule["MCP-DOC-001"]["level"] == "note"

    res = by_rule["MCP-TRIFECTA-001"]
    assert driver["rules"][res["ruleIndex"]]["id"] == "MCP-TRIFECTA-001"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "config/mcp.json"
    assert loc["region"]["startLine"] == 14
    fps = res["partialFingerprints"]
    assert len(fps["primaryLocationLineHash"]) == 64
    assert len(fps["mcpgov/logicalFingerprint/v1"]) == 64

    # Logical fingerprint remains stable if line shifts; line hash changes
    shifted = bundle.model_copy(
        update={
            "findings": tuple(
                f.model_copy(update={"line": 99}) if f.finding_id == "F-001" else f
                for f in bundle.findings
            )
        }
    )
    shifted_res = {r["ruleId"]: r for r in to_sarif(shifted)["runs"][0]["results"]}[
        "MCP-TRIFECTA-001"
    ]
    assert (
        shifted_res["partialFingerprints"]["mcpgov/logicalFingerprint/v1"]
        == fps["mcpgov/logicalFingerprint/v1"]
    )
    assert (
        shifted_res["partialFingerprints"]["primaryLocationLineHash"]
        != fps["primaryLocationLineHash"]
    )


def test_to_oscal_assessment_results_structure_uuids_and_evidence_binding() -> None:
    bundle = _make_sample_bundle()
    doc = to_oscal_assessment_results(bundle)

    ar = doc["assessment-results"]
    _assert_uuid5(ar["uuid"])
    assert ar["metadata"]["oscal-version"] == "1.1.2"
    assert ar["metadata"]["last-modified"] == "2026-05-01T12:00:00Z"
    assert ar["import-ap"]["href"] == "#mcpgov-static-assessment-plan"

    assert len(ar["results"]) == 1
    result = ar["results"][0]
    _assert_uuid5(result["uuid"])

    # Reviewed controls include all controls from assessments and findings
    include_controls = result["reviewed-controls"]["control-selections"][0]["include-controls"]
    reviewed_ids = [c["control-id"] for c in include_controls]
    assert reviewed_ids == [
        "EU-AI-ACT-ART-11",
        "EU-AI-ACT-ART-9",
        "ISO-42001-A.6.2",
        "NIST-AI-RMF-MANAGE-1.1",
        "NIST-GAI-2.1",
    ]

    # Observations bind every artifact SHA-256 digest plus flow edges
    observations = result["observations"]
    assert len(observations) == 4  # 3 artifacts + 1 flow edge
    obs_uuids = set()
    observed_digests = set()
    for obs in observations:
        _assert_uuid5(obs["uuid"])
        obs_uuids.add(obs["uuid"])
        for prop in obs["props"]:
            if prop["name"] == "sha256":
                observed_digests.add(prop["value"])
    assert observed_digests == {DIGEST_A, DIGEST_B, DIGEST_C}

    # Findings include 4 control assessments + 3 technical findings, linked to valid observations
    oscal_findings = result["findings"]
    assert len(oscal_findings) == 7
    for finding in oscal_findings:
        _assert_uuid5(finding["uuid"])
        assert finding["target"]["status"]["state"] in {"satisfied", "not-satisfied"}
        for rel in finding.get("related-observations", []):
            assert rel["observation-uuid"] in obs_uuids

    # Check status mappings for all 4 AssessmentStatus values
    status_by_target = {
        f["target"]["target-id"]: f["target"]["status"]
        for f in oscal_findings
        if f["target"]["type"] == "objective-id"
    }
    assert status_by_target["EU-AI-ACT-ART-9"] == {"state": "not-satisfied", "reason": "fail"}
    assert status_by_target["EU-AI-ACT-ART-11"] == {"state": "not-satisfied", "reason": "other"}
    assert status_by_target["ISO-42001-A.6.2"] == {"state": "not-satisfied", "reason": "other"}
    assert status_by_target["NIST-GAI-2.1"] == {
        "state": "satisfied",
        "reason": "not-applicable",
    }


def test_to_oscal_component_definition_models_mcp_servers() -> None:
    bundle = _make_sample_bundle()
    doc = to_oscal_component_definition(bundle)

    cd = doc["component-definition"]
    _assert_uuid5(cd["uuid"])
    assert cd["metadata"]["oscal-version"] == "1.1.2"

    components = cd["components"]
    assert [c["title"] for c in components] == ["shell-runner", "web-fetcher"]

    shell_comp, web_comp = components
    _assert_uuid5(shell_comp["uuid"])
    _assert_uuid5(web_comp["uuid"])
    assert shell_comp["type"] == "software"

    shell_props = [(p["name"], p["value"]) for p in shell_comp["props"]]
    assert ("transport", "stdio") in shell_props
    assert ("pinned", "false") in shell_props
    assert ("command", "npx") in shell_props
    assert ("capability", "exec_shell") in shell_props
    assert ("env-key", "API_TOKEN") in shell_props
    assert ("tool", "run_cmd") in shell_props
    assert ("meta:owner", "platform") in shell_props

    web_props = [(p["name"], p["value"]) for p in web_comp["props"]]
    assert ("transport", "streamable_http") in web_props
    assert ("pinned", "true") in web_props
    assert ("version-ref", "1.4.2") in web_props
    assert ("egress-host", "api.example.com") in web_props

    # Control implementations attached per framework
    assert "control-implementations" in shell_comp
    impl_sources = [ci["source"] for ci in shell_comp["control-implementations"]]
    assert impl_sources == [
        "urn:mcpgov:framework:eu_ai_act",
        "urn:mcpgov:framework:iso_42001",
        "urn:mcpgov:framework:nist_ai_600_1",
    ]


def test_to_annex_iv_markdown_sections_and_content() -> None:
    bundle = _make_sample_bundle()
    md = to_annex_iv_markdown(bundle)

    assert md.startswith("# Draft input for EU AI Act Annex IV technical documentation\n")
    assert "nothing of points 4, 6, 8 and 9." in md
    assert "## 1. General description of the system (Annex IV, point 1)" in md
    assert "## 2. Architecture, components and capability flows (Annex IV, point 2)" in md
    assert "## 3. Files read and their digests (Annex IV, point 1(c))" in md
    assert "## 4. Findings, as input for risk management (Annex IV, point 5)" in md
    assert "## 5. Status of controls (Annex IV, point 7)" in md
    assert "## 6. Human oversight and logs (Annex IV, points 2(e) and 3)" in md

    assert "shell-runner" in md
    assert "web-fetcher" in md
    assert DIGEST_A in md
    assert "| critical | F-001 | shell-runner | `config/mcp.json:14` |" in md
    assert "EU-AI-ACT-ART-9" in md
    assert "`web-fetcher`" in md


def test_to_json_canonical_and_serializable() -> None:
    bundle = _make_sample_bundle()
    payload = to_json(bundle)

    serialized = json.dumps(payload, sort_keys=True)
    roundtrip = json.loads(serialized)
    assert roundtrip == payload
    assert payload["generated_at"] == "2026-05-01T12:00:00Z"
    assert [s["name"] for s in payload["servers"]] == ["shell-runner", "web-fetcher"]
    assert payload["servers"][0]["env_keys"] == ["API_TOKEN", "AWS_SECRET_ACCESS_KEY"]
    assert payload["servers"][0]["capabilities"] == ["exec_shell", "fs_write", "secret_env"]


def test_all_exporters_are_byte_deterministic_across_ordering_and_timezones() -> None:
    bundle_a = _make_sample_bundle(reverse_order=False, tz_offset_hours=0)
    bundle_b = _make_sample_bundle(reverse_order=True, tz_offset_hours=2)

    assert json.dumps(to_sarif(bundle_a), sort_keys=True) == json.dumps(
        to_sarif(bundle_b), sort_keys=True
    )
    assert json.dumps(to_oscal_assessment_results(bundle_a), sort_keys=True) == json.dumps(
        to_oscal_assessment_results(bundle_b), sort_keys=True
    )
    assert json.dumps(to_oscal_component_definition(bundle_a), sort_keys=True) == json.dumps(
        to_oscal_component_definition(bundle_b), sort_keys=True
    )
    assert to_annex_iv_markdown(bundle_a) == to_annex_iv_markdown(bundle_b)
    assert json.dumps(to_json(bundle_a), sort_keys=True) == json.dumps(
        to_json(bundle_b), sort_keys=True
    )


def test_all_exporters_handle_empty_bundle() -> None:
    empty = _make_empty_bundle()

    sarif = to_sarif(empty)
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["rules"] == []

    oscal_ar = to_oscal_assessment_results(empty)
    ar_result = oscal_ar["assessment-results"]["results"][0]
    assert ar_result["observations"] == []
    assert ar_result["findings"] == []
    assert "include-all" in ar_result["reviewed-controls"]["control-selections"][0]

    oscal_cd = to_oscal_component_definition(empty)
    assert oscal_cd["component-definition"]["components"] == []

    md = to_annex_iv_markdown(empty)
    assert "No MCP servers were discovered" in md
    assert "No findings." in md

    data = to_json(empty)
    assert data["artifacts"] == []
    assert data["servers"] == []
    assert data["findings"] == []
