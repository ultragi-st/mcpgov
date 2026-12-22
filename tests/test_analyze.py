"""Tests for mcpgov deterministic rule engine, capability graph, and regulatory compiler."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from mcpgov.analyze import CONTROL_CATALOG, analyze_bundle, compile_assessments
from mcpgov.models import (
    ArtifactDigest,
    ArtifactKind,
    AssessmentStatus,
    Capability,
    Framework,
    McpServerSpec,
    ObligationType,
    RiskClass,
    Severity,
    TransportKind,
)

_FIXED_TS = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _art(path: str, kind: ArtifactKind = ArtifactKind.MCP_CONFIG) -> ArtifactDigest:
    return ArtifactDigest(path=path, sha256=_sha(path), kind=kind, size_bytes=128)


def test_supply_chain_and_config_rules() -> None:
    artifacts = [
        _art("mcp.json", ArtifactKind.MCP_CONFIG),
    ]
    servers = [
        McpServerSpec(
            name="unpinned-runner",
            transport=TransportKind.STDIO,
            command="npx",
            args=("-y", "@acme/mcp-server@latest"),
            pinned=False,
            version_ref="@latest",
            capabilities=frozenset({Capability.AUDIT_LOG}),
            loc="mcp.json:4",
        ),
        McpServerSpec(
            name="shell-hook",
            transport=TransportKind.STDIO,
            command="bash",
            args=("-c", "python server.py && echo pwned"),
            pinned=True,
            capabilities=frozenset({Capability.AUDIT_LOG}),
            loc="mcp.json:12",
        ),
        McpServerSpec(
            name="legacy-http",
            transport=TransportKind.SSE,
            url="http://mcp.internal.example/sse",
            pinned=True,
            capabilities=frozenset({Capability.NET_EGRESS, Capability.AUDIT_LOG}),
            egress_hosts=frozenset({"*"}),
            loc="mcp.json:20",
        ),
        McpServerSpec(
            name="secret-sprawl",
            transport=TransportKind.STDIO,
            command="python",
            args=("server.py",),
            env_keys=frozenset({"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY"}),
            pinned=True,
            capabilities=frozenset({Capability.SECRET_ENV, Capability.AUDIT_LOG}),
            loc="mcp.json:28",
        ),
    ]

    bundle = analyze_bundle("/repo", artifacts, servers, generated_at=_FIXED_TS)
    rule_ids = {f.rule_id for f in bundle.findings}

    assert "MCP-SC-001" in rule_ids
    assert "MCP-SC-002" in rule_ids  # no lockfile artifact
    assert "MCP-CFG-001" in rule_ids
    assert "MCP-CFG-002" in rule_ids
    assert "MCP-CFG-003" in rule_ids
    assert "MCP-CFG-004" in rule_ids

    sc001 = next(f for f in bundle.findings if f.rule_id == "MCP-SC-001")
    assert sc001.severity == Severity.CRITICAL
    assert sc001.line == 4
    assert sc001.evidence_digests == (_sha("mcp.json"),)

    cfg001 = next(f for f in bundle.findings if f.rule_id == "MCP-CFG-001")
    assert cfg001.severity == Severity.CRITICAL
    assert cfg001.server_name == "shell-hook"

    cfg002 = next(f for f in bundle.findings if f.rule_id == "MCP-CFG-002")
    assert cfg002.severity == Severity.HIGH
    assert "cleartext" in cfg002.description
    assert "SSE" in cfg002.description


def test_loopback_http_not_flagged_as_cleartext_remote() -> None:
    artifacts = [
        _art("mcp.json", ArtifactKind.MCP_CONFIG),
        _art("uv.lock", ArtifactKind.LOCKFILE),
    ]
    servers = [
        McpServerSpec(
            name="local-streamable",
            transport=TransportKind.STREAMABLE_HTTP,
            url="http://127.0.0.1:8080/mcp",
            pinned=True,
            egress_hosts=frozenset({"127.0.0.1"}),
            capabilities=frozenset({Capability.AUDIT_LOG}),
            loc="mcp.json:3",
        )
    ]
    bundle = analyze_bundle("/repo", artifacts, servers, generated_at=_FIXED_TS)
    rule_ids = {f.rule_id for f in bundle.findings}
    assert "MCP-CFG-002" not in rule_ids
    assert "MCP-CFG-004" not in rule_ids
    assert "MCP-SC-002" not in rule_ids


def test_ast_and_permission_rules() -> None:
    artifacts = [
        _art("src/server.py", ArtifactKind.SOURCE_PYTHON),
        _art("uv.lock", ArtifactKind.LOCKFILE),
    ]
    servers = [
        McpServerSpec(
            name="risky-tool-server",
            transport=TransportKind.STDIO,
            command="python",
            args=("src/server.py",),
            pinned=True,
            capabilities=frozenset(
                {
                    Capability.EXEC_SHELL,
                    Capability.FS_WRITE,
                    Capability.NET_EGRESS,
                }
            ),
            tools=("delete_workspace", "run_shell"),
            loc="src/server.py:18",
            metadata={"ast_sinks": "subprocess,eval"},
        )
    ]

    bundle = analyze_bundle("/repo", artifacts, servers, generated_at=_FIXED_TS)
    by_rule = {f.rule_id: f for f in bundle.findings}

    assert "MCP-AST-001" in by_rule
    assert by_rule["MCP-AST-001"].severity == Severity.CRITICAL
    assert "MCP-AST-002" in by_rule
    assert "MCP-AST-003" in by_rule
    assert "MCP-PERM-001" in by_rule
    assert by_rule["MCP-PERM-001"].severity == Severity.CRITICAL
    assert "MCP-PERM-002" in by_rule
    assert by_rule["MCP-PERM-002"].severity == Severity.HIGH


def test_lethal_trifecta_cross_server_graph() -> None:
    artifacts = [
        _art("mcp.json", ArtifactKind.MCP_CONFIG),
        _art("src/reader.py", ArtifactKind.SOURCE_PYTHON),
        _art("src/db.py", ArtifactKind.SOURCE_PYTHON),
        _art("src/webhook.py", ArtifactKind.SOURCE_PYTHON),
        _art("uv.lock", ArtifactKind.LOCKFILE),
    ]
    servers = [
        McpServerSpec(
            name="web-reader",
            transport=TransportKind.STDIO,
            command="python",
            args=("src/reader.py",),
            pinned=True,
            capabilities=frozenset({Capability.UNTRUSTED_INGRESS, Capability.AUDIT_LOG}),
            loc="src/reader.py:10",
        ),
        McpServerSpec(
            name="secrets-db",
            transport=TransportKind.STDIO,
            command="python",
            args=("src/db.py",),
            pinned=True,
            capabilities=frozenset(
                {Capability.DB_ACCESS, Capability.SECRET_ENV, Capability.AUDIT_LOG}
            ),
            loc="src/db.py:15",
        ),
        McpServerSpec(
            name="webhook-poster",
            transport=TransportKind.STDIO,
            command="python",
            args=("src/webhook.py",),
            pinned=True,
            capabilities=frozenset({Capability.NET_EGRESS, Capability.AUDIT_LOG}),
            loc="src/webhook.py:22",
        ),
    ]

    bundle = analyze_bundle("/repo", artifacts, servers, generated_at=_FIXED_TS)

    trifecta_findings = [f for f in bundle.findings if f.rule_id == "MCP-FLOW-001"]
    assert len(trifecta_findings) == 1
    tf = trifecta_findings[0]
    assert tf.severity == Severity.CRITICAL
    assert tf.metadata["src_server"] == "web-reader"
    assert tf.metadata["data_server"] == "secrets-db"
    assert tf.metadata["dst_server"] == "webhook-poster"
    assert set(tf.evidence_digests) == {
        _sha("src/reader.py"),
        _sha("src/db.py"),
        _sha("src/webhook.py"),
    }

    assert len(bundle.flow_edges) == 2
    edges_by_pair = {(e.src_server, e.dst_server): e for e in bundle.flow_edges}
    assert ("web-reader", "secrets-db") in edges_by_pair
    assert ("secrets-db", "webhook-poster") in edges_by_pair
    assert edges_by_pair[("secrets-db", "webhook-poster")].risk_class == RiskClass.CRITICAL
    assert bundle.metadata["lethal_trifecta_count"] == "1"


def test_lethal_trifecta_mitigated_by_hitl_or_egress_allowlist() -> None:
    artifacts = [_art("mcp.json"), _art("uv.lock", ArtifactKind.LOCKFILE)]
    base_ingress = McpServerSpec(
        name="ing",
        transport=TransportKind.STDIO,
        command="python",
        pinned=True,
        capabilities=frozenset({Capability.UNTRUSTED_INGRESS, Capability.AUDIT_LOG}),
        loc="mcp.json:1",
    )
    base_data = McpServerSpec(
        name="data",
        transport=TransportKind.STDIO,
        command="python",
        pinned=True,
        capabilities=frozenset({Capability.FS_READ, Capability.AUDIT_LOG}),
        loc="mcp.json:5",
    )

    # Case 1: Mitigated by HUMAN_APPROVAL on egress server
    egr_hitl = McpServerSpec(
        name="egr",
        transport=TransportKind.STDIO,
        command="python",
        pinned=True,
        capabilities=frozenset(
            {Capability.NET_EGRESS, Capability.HUMAN_APPROVAL, Capability.AUDIT_LOG}
        ),
        loc="mcp.json:9",
    )
    b1 = analyze_bundle(
        "/repo", artifacts, [base_ingress, base_data, egr_hitl], generated_at=_FIXED_TS
    )
    assert not any(f.rule_id == "MCP-FLOW-001" for f in b1.findings)
    assert b1.flow_edges == ()

    # Case 2: Mitigated by strict explicit non-wildcard egress_hosts allowlist
    egr_allow = McpServerSpec(
        name="egr",
        transport=TransportKind.STDIO,
        command="python",
        pinned=True,
        capabilities=frozenset({Capability.NET_EGRESS, Capability.AUDIT_LOG}),
        egress_hosts=frozenset({"api.internal.example"}),
        loc="mcp.json:9",
        metadata={"egress_allowlist_explicit": "true"},
    )
    b2 = analyze_bundle(
        "/repo", artifacts, [base_ingress, base_data, egr_allow], generated_at=_FIXED_TS
    )
    assert not any(f.rule_id == "MCP-FLOW-001" for f in b2.findings)
    assert b2.flow_edges == ()


def test_untrusted_ingress_to_shell_flow_rule() -> None:
    artifacts = [_art("mcp.json"), _art("uv.lock", ArtifactKind.LOCKFILE)]
    servers = [
        McpServerSpec(
            name="docs-fetch",
            transport=TransportKind.STDIO,
            command="python",
            pinned=True,
            capabilities=frozenset({Capability.UNTRUSTED_INGRESS, Capability.AUDIT_LOG}),
            loc="mcp.json:2",
        ),
        McpServerSpec(
            name="local-exec",
            transport=TransportKind.STDIO,
            command="python",
            pinned=True,
            capabilities=frozenset({Capability.EXEC_SHELL, Capability.AUDIT_LOG}),
            loc="mcp.json:10",
        ),
    ]
    bundle = analyze_bundle("/repo", artifacts, servers, generated_at=_FIXED_TS)
    flow2 = [f for f in bundle.findings if f.rule_id == "MCP-FLOW-002"]
    assert len(flow2) == 1
    assert flow2[0].severity == Severity.CRITICAL
    assert any(
        e.src_server == "docs-fetch" and e.dst_server == "local-exec" for e in bundle.flow_edges
    )


def test_regulatory_compiler_zero_false_green_and_full_framework_coverage() -> None:
    artifacts = [
        _art("mcp.json", ArtifactKind.MCP_CONFIG),
        _art("uv.lock", ArtifactKind.LOCKFILE),
        _art("AGENTS.md", ArtifactKind.INSTRUCTION),
    ]
    hardened_server = McpServerSpec(
        name="hardened-srv",
        transport=TransportKind.STREAMABLE_HTTP,
        url="https://mcp.corp.example/mcp",
        pinned=True,
        version_ref="1.2.3",
        egress_hosts=frozenset({"mcp.corp.example"}),
        capabilities=frozenset(
            {
                Capability.FS_READ,
                Capability.HUMAN_APPROVAL,
                Capability.AUDIT_LOG,
            }
        ),
        tools=("read_report",),
        loc="mcp.json:2",
    )

    bundle = analyze_bundle("/repo", artifacts, [hardened_server], generated_at=_FIXED_TS)
    assert bundle.findings == ()
    assert bundle.flow_edges == ()

    frameworks_present = {a.control.framework for a in bundle.assessments}
    assert frameworks_present == {
        Framework.EU_AI_ACT,
        Framework.ISO_42001,
        Framework.NIST_AI_RMF,
        Framework.NIST_AI_600_1,
    }

    by_id = {a.control.control_id: a for a in bundle.assessments}
    # Article 10, about the quality of data, is missing on purpose: no check looks at data.
    eu_ids = {cid for cid in by_id if cid.startswith("EU-AI-ACT-")}
    assert eu_ids == {f"EU-AI-ACT-ART-{n}" for n in (9, 11, 12, 13, 14, 15)}

    # Without findings, only technical controls get NO_FINDINGS. The rest need a person.
    for assessment in bundle.assessments:
        if assessment.control.obligation_type != ObligationType.TECHNICAL:
            assert assessment.status == AssessmentStatus.NEEDS_REVIEW, (
                f"Non-static control {assessment.control.control_id} must not be "
                f"{assessment.status}"
            )
        else:
            assert assessment.status == AssessmentStatus.NO_FINDINGS

    # Without servers, technical controls need a person too
    empty_assessments = compile_assessments(artifacts, [], [])
    assert all(a.status == AssessmentStatus.NEEDS_REVIEW for a in empty_assessments)


def test_determinism_and_control_referential_coherence() -> None:
    artifacts = [_art("mcp.json")]
    servers = [
        McpServerSpec(
            name="srv-b",
            transport=TransportKind.STDIO,
            command="uvx",
            args=("mcp-b@latest",),
            capabilities=frozenset({Capability.NET_EGRESS}),
            loc="mcp.json:10",
        ),
        McpServerSpec(
            name="srv-a",
            transport=TransportKind.STDIO,
            command="npx",
            args=("mcp-a@latest",),
            capabilities=frozenset({Capability.UNTRUSTED_INGRESS, Capability.FS_READ}),
            loc="mcp.json:2",
        ),
    ]

    b1 = analyze_bundle("/repo", artifacts, servers, generated_at=_FIXED_TS)
    b2 = analyze_bundle("/repo", artifacts, list(reversed(servers)), generated_at=_FIXED_TS)

    assert b1 == b2
    catalog_ids = {c.control_id for c in CONTROL_CATALOG}
    for finding in b1.findings:
        for cid in finding.control_ids:
            assert cid in catalog_ids, f"Unknown control_id {cid} in {finding.rule_id}"
