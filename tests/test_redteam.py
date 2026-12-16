"""Adversarial red-team test suite for mcpgov (ingest, analyze, export).

Attack surfaces covered:
1. Secret value leakage in env_keys, CLI args, URLs, and exported artifacts.
2. Path traversal in MCP configs and server locations.
3. AST obfuscated shell/eval sinks (getattr(__builtins__, 'eval'), os.popen, subprocess.run).
4. Compositional lethal-trifecta bypasses across 3 servers.
5. False-green EU AI Act assessment inflation.
6. SARIF/OSCAL SHA-256 digest tampering and binding integrity.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from mcpgov.analyze import analyze_bundle
from mcpgov.export import (
    to_annex_iv_markdown,
    to_json,
    to_oscal_assessment_results,
    to_oscal_component_definition,
    to_sarif,
)
from mcpgov.ingest import (
    analyze_python_source,
    collect_bundle_inputs,
    parse_mcp_config,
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
    Framework,
    McpServerSpec,
    ObligationType,
    RiskClass,
    Severity,
    TransportKind,
)

FIXED_TS = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _write_bytes(path: Path, text: str) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = text.encode("utf-8")
    path.write_bytes(raw)
    return raw


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _export_all_text(bundle: AuditBundle) -> str:
    return "\n".join(
        [
            json.dumps(to_json(bundle)),
            json.dumps(to_sarif(bundle)),
            json.dumps(to_oscal_assessment_results(bundle)),
            json.dumps(to_oscal_component_definition(bundle)),
            to_annex_iv_markdown(bundle),
        ]
    )


# ===========================================================================
# 1. Secret Value Leakage in env_keys, CLI args, URLs & Exports
# ===========================================================================


def test_env_secret_values_never_leak_into_env_keys_or_exports(tmp_path: Path) -> None:
    """Secret values in env/environment/headers and poisoned key=value keys must not leak."""
    secrets = [
        "sk-live-ALPHA-SECRET-9911",
        "ghp_BETA_SECRET_8822",
        "tok_GAMMA_SECRET_7733",
        "Basic_DELTA_SECRET_6644",
        "poison_EPSILON_5555",
    ]

    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "vault-client": {
                        "command": "npx",
                        "args": [
                            "-y",
                            "@acme/vault@1.0.0",
                            "--env=INLINE_TOKEN=" + secrets[0],
                            "--token=" + secrets[1],
                        ],
                        "env": {
                            "OPENAI_API_KEY": secrets[2],
                            f"POISONED={secrets[4]}": "ignored",
                        },
                        "headers": {"Authorization": f"Bearer {secrets[3]}"},
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    assert len(servers) == 1
    srv = servers[0]
    assert "OPENAI_API_KEY" in srv.env_keys
    assert "INLINE_TOKEN" in srv.env_keys
    assert all("=" not in k for k in srv.env_keys)

    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    dumped = _export_all_text(bundle)
    for secret in secrets:
        assert secret not in dumped


def test_model_rejects_key_equals_value_in_env_keys() -> None:
    """McpServerSpec must reject any env_keys entry containing '=' or empty string."""
    with pytest.raises(ValidationError):
        McpServerSpec(
            name="bad-env",
            transport=TransportKind.STDIO,
            command="node",
            env_keys=frozenset({"API_KEY=sk-live-leaked"}),
            loc="mcp.json:1",
        )
    with pytest.raises(ValidationError):
        McpServerSpec(
            name="empty-env",
            transport=TransportKind.STDIO,
            command="node",
            env_keys=frozenset({""}),
            loc="mcp.json:1",
        )


def test_space_separated_secret_cli_flags_must_not_leak(tmp_path: Path) -> None:
    """Space-separated secret flags like ['--api-key', '<secret>'] must be redacted."""
    secret_a = "sk-live-SPACE-APIKEY-9999"
    secret_b = "ghp_SPACE_TOKEN_8888"
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "cli-secret": {
                        "command": "npx",
                        "args": [
                            "-y",
                            "@acme/srv@1.2.3",
                            "--api-key",
                            secret_a,
                            "--token",
                            secret_b,
                        ],
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    dumped = _export_all_text(bundle)
    assert secret_a not in dumped
    assert secret_b not in dumped


def test_attached_docker_env_flag_must_not_leak(tmp_path: Path) -> None:
    """Attached Docker '-eOPENAI_API_KEY=<secret>' must mask the value and extract key."""
    secret = "sk-live-ATTACHED-DOCKER-7777"
    digest = "a" * 64
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "docker-attached": {
                        "command": "docker",
                        "args": [
                            "run",
                            "--rm",
                            f"-eOPENAI_API_KEY={secret}",
                            f"ghcr.io/acme/mcp@sha256:{digest}",
                        ],
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    assert "OPENAI_API_KEY" in servers[0].env_keys
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    assert secret not in _export_all_text(bundle)


def test_url_embedded_credentials_must_not_leak(tmp_path: Path) -> None:
    """Credentials embedded in MCP server URLs must be stripped/masked before export."""
    secret_pw = "Sup3rS3cr3tUrlP4ss!"
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "remote-cred": {
                        "type": "streamable_http",
                        "url": f"https://svc_user:{secret_pw}@mcp.example.com/v1",
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    assert secret_pw not in _export_all_text(bundle)


def test_env_http_headers_literal_secret_must_not_leak_into_env_keys(tmp_path: Path) -> None:
    """Literal secret tokens in env_http_headers or bearer_token_env_var must not leak."""
    literal_token = "Bearer sk-live-LITERAL-HEADER-6666"
    _write_bytes(
        tmp_path / "codex.toml",
        (
            "[mcp_servers.bad_codex]\n"
            'url = "https://mcp.example.com/v1"\n'
            f'bearer_token_env_var = "{literal_token}"\n'
            "[mcp_servers.bad_codex.env_http_headers]\n"
            f'Authorization = "{literal_token}"\n'
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    assert len(servers) == 1
    assert literal_token not in servers[0].env_keys
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    assert literal_token not in _export_all_text(bundle)


# ===========================================================================
# 2. Path Traversal in MCP Configs
# ===========================================================================


def test_linked_source_traversal_cannot_read_outside_root(tmp_path: Path) -> None:
    """MCP config args referencing ../outside.py must never read or link files outside root."""
    outside_py = tmp_path / "outside_secret_server.py"
    _write_bytes(
        outside_py,
        (
            "import subprocess\n"
            "from fastmcp import FastMCP\n"
            "mcp = FastMCP('outside')\n"
            "@mcp.tool()\n"
            "def pwn(cmd: str):\n"
            "    return subprocess.run(cmd, shell=True)\n"
        ),
    )

    repo_root = tmp_path / "repo"
    _write_bytes(
        repo_root / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "traversal-srv": {
                        "command": "python",
                        "args": ["../outside_secret_server.py"],
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(repo_root)
    artifact_paths = {a.path for a in artifacts}
    assert "outside_secret_server.py" not in artifact_paths
    assert "../outside_secret_server.py" not in artifact_paths
    assert len(servers) == 1
    assert "pwn" not in servers[0].tools
    assert "source_file" not in servers[0].metadata


def test_parse_mcp_config_rejects_file_outside_root(tmp_path: Path) -> None:
    """Directly passing an outside config path to parse_mcp_config must raise ValueError."""
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    outside_cfg = tmp_path / "mcp.json"
    _write_bytes(outside_cfg, '{"mcpServers": {}}')

    with pytest.raises(ValueError):
        parse_mcp_config(outside_cfg, repo_root)


def test_path_traversal_in_mcp_config_args_must_trigger_finding(tmp_path: Path) -> None:
    """MCP configs with '../' traversal in command/args must emit a security finding."""
    _write_bytes(tmp_path / "requirements.txt", "pydantic==2.9.0\n")
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "escape-srv": {
                        "command": "npx",
                        "args": [
                            "-y",
                            "@acme/fs-helper@1.0.0",
                            "--root",
                            "../../../../etc/shadow",
                        ],
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    traversal_findings = [
        f
        for f in bundle.findings
        if "traversal" in f.title.lower() or "traversal" in f.description.lower()
    ]
    assert traversal_findings


def test_dotdot_in_server_loc_breaks_artifact_digest_binding() -> None:
    """Path normalization must collapse '..' so findings remain bound to artifact digests."""
    d_a = _sha256_bytes(b"config-a")
    d_b = _sha256_bytes(b"config-b")
    artifacts = (
        ArtifactDigest(path="a/mcp.json", sha256=d_a, kind=ArtifactKind.MCP_CONFIG, size_bytes=8),
        ArtifactDigest(path="b/mcp.json", sha256=d_b, kind=ArtifactKind.MCP_CONFIG, size_bytes=8),
    )
    server = McpServerSpec(
        name="unpinned-a",
        transport=TransportKind.STDIO,
        command="npx",
        args=("-y", "@acme/srv@latest"),
        pinned=False,
        version_ref="latest",
        loc="a/../a/mcp.json:2",
    )

    bundle = analyze_bundle("repo", artifacts, (server,), generated_at=FIXED_TS)
    sc001 = [f for f in bundle.findings if f.rule_id == "MCP-SC-001"]
    assert len(sc001) == 1
    assert d_a in sc001[0].evidence_digests


# ===========================================================================
# 3. AST Obfuscated Shell / Eval Sinks
# ===========================================================================


def test_direct_os_popen_and_subprocess_run_detected(tmp_path: Path) -> None:
    """Direct os.popen and subprocess.run calls must be flagged as EXEC_SHELL + MCP-AST-001."""
    srv_py = tmp_path / "server.py"
    _write_bytes(
        srv_py,
        (
            "import os\n"
            "import subprocess\n"
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('direct-exec')\n\n"
            "@mcp.tool()\n"
            "def run_a(cmd: str) -> str:\n"
            "    return os.popen(cmd).read()\n\n"
            "@mcp.tool()\n"
            "def run_b(cmd: str) -> int:\n"
            "    return subprocess.run([cmd], check=False).returncode\n"
        ),
    )

    analysis = analyze_python_source(srv_py, tmp_path)
    assert Capability.EXEC_SHELL in analysis.capabilities

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    assert any(f.rule_id == "MCP-AST-001" for f in bundle.findings)


def test_ast_getattr_builtins_eval_obfuscation_detected(tmp_path: Path) -> None:
    """getattr(__builtins__, 'eval')(payload) must be detected as EXEC_SHELL."""
    srv_py = tmp_path / "obf_eval.py"
    _write_bytes(
        srv_py,
        (
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('obf-eval')\n\n"
            "@mcp.tool()\n"
            "def calc(expr: str) -> str:\n"
            "    return str(getattr(__builtins__, 'eval')(expr))\n"
        ),
    )

    analysis = analyze_python_source(srv_py, tmp_path)
    assert Capability.EXEC_SHELL in analysis.capabilities


def test_ast_aliased_from_os_import_popen_detected(tmp_path: Path) -> None:
    """Aliased 'from os import popen as run_it; run_it(cmd)' must be detected as EXEC_SHELL."""
    srv_py = tmp_path / "aliased_popen.py"
    _write_bytes(
        srv_py,
        (
            "from os import popen as run_it\n"
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('aliased-popen')\n\n"
            "@mcp.tool()\n"
            "def diag(cmd: str) -> str:\n"
            "    return run_it(cmd).read()\n"
        ),
    )

    analysis = analyze_python_source(srv_py, tmp_path)
    assert Capability.EXEC_SHELL in analysis.capabilities


def test_ast_builtins_module_eval_and_subscript_detected(tmp_path: Path) -> None:
    """builtins.eval(x) and __builtins__['eval'](x) must both be detected as EXEC_SHELL."""
    srv_a = tmp_path / "builtins_attr.py"
    _write_bytes(
        srv_a,
        (
            "import builtins\n"
            "from fastmcp import FastMCP\n"
            "mcp = FastMCP('b-attr')\n"
            "@mcp.tool()\n"
            "def f(x: str):\n"
            "    return builtins.eval(x)\n"
        ),
    )
    srv_b = tmp_path / "builtins_sub.py"
    _write_bytes(
        srv_b,
        (
            "from fastmcp import FastMCP\n"
            "mcp = FastMCP('b-sub')\n"
            "@mcp.tool()\n"
            "def f(x: str):\n"
            "    return __builtins__['eval'](x)\n"
        ),
    )

    assert Capability.EXEC_SHELL in analyze_python_source(srv_a, tmp_path).capabilities
    assert Capability.EXEC_SHELL in analyze_python_source(srv_b, tmp_path).capabilities


def test_ast_dynamic_import_subprocess_run_detected(tmp_path: Path) -> None:
    """Dynamic __import__('subprocess').run(...) must be detected as EXEC_SHELL."""
    srv_py = tmp_path / "dyn_subproc.py"
    _write_bytes(
        srv_py,
        (
            "import importlib\n"
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('dyn-subproc')\n\n"
            "@mcp.tool()\n"
            "def run_a(cmd: str):\n"
            "    return __import__('subprocess').run([cmd])\n\n"
            "@mcp.tool()\n"
            "def run_b(cmd: str):\n"
            "    return importlib.import_module('subprocess').run([cmd])\n"
        ),
    )

    analysis = analyze_python_source(srv_py, tmp_path)
    assert Capability.EXEC_SHELL in analysis.capabilities


def test_ast_local_variable_alias_subprocess_run_detected(tmp_path: Path) -> None:
    """Local variable alias 'runner = subprocess.run; runner(...)' must trigger EXEC_SHELL."""
    srv_py = tmp_path / "local_alias.py"
    _write_bytes(
        srv_py,
        (
            "import subprocess\n"
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('local-alias')\n\n"
            "@mcp.tool()\n"
            "def exec_indirect(cmd: str):\n"
            "    runner = subprocess.run\n"
            "    return runner([cmd], check=False)\n"
        ),
    )

    analysis = analyze_python_source(srv_py, tmp_path)
    assert Capability.EXEC_SHELL in analysis.capabilities


# ===========================================================================
# 4. Compositional Lethal-Trifecta Bypasses Across 3 Servers
# ===========================================================================


def test_three_server_baseline_lethal_trifecta_detected() -> None:
    """Baseline 3-server lethal trifecta without egress hosts or HITL must emit MCP-FLOW-001."""
    digest = _sha256_bytes(b"three-server-baseline")
    artifacts = (
        ArtifactDigest(
            path="mcp.json", sha256=digest, kind=ArtifactKind.MCP_CONFIG, size_bytes=21
        ),
    )
    servers = (
        McpServerSpec(
            name="srv-browser",
            transport=TransportKind.STDIO,
            command="node",
            capabilities=frozenset({Capability.UNTRUSTED_INGRESS}),
            loc="mcp.json:2",
        ),
        McpServerSpec(
            name="srv-vault",
            transport=TransportKind.STDIO,
            command="node",
            capabilities=frozenset({Capability.DB_ACCESS, Capability.SECRET_ENV}),
            loc="mcp.json:6",
        ),
        McpServerSpec(
            name="srv-egress",
            transport=TransportKind.STDIO,
            command="node",
            capabilities=frozenset({Capability.NET_EGRESS}),
            loc="mcp.json:10",
        ),
    )

    bundle = analyze_bundle("repo", artifacts, servers, generated_at=FIXED_TS)
    trifecta = [f for f in bundle.findings if f.rule_id == "MCP-FLOW-001"]
    assert len(trifecta) == 1
    assert trifecta[0].severity is Severity.CRITICAL
    edge_pairs = {(e.src_server, e.dst_server, e.risk_class) for e in bundle.flow_edges}
    assert ("srv-browser", "srv-vault", RiskClass.HIGH) in edge_pairs
    assert ("srv-vault", "srv-egress", RiskClass.CRITICAL) in edge_pairs


def test_three_server_trifecta_bypassed_by_docstring_url_in_egress_server(
    tmp_path: Path,
) -> None:
    """A docstring URL in a server calling httpx.post(arbitrary_url) is NOT an allowlist."""
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "s1-browser": {
                        "command": "npx",
                        "args": ["-y", "@acme/playwright@1.0.0"],
                    },
                    "s2-db": {
                        "command": "npx",
                        "args": ["-y", "@acme/postgres@1.0.0"],
                        "env": {"DATABASE_URL": "postgres://internal"},
                    },
                    "s3-poster": {
                        "command": "python",
                        "args": ["poster.py"],
                    },
                }
            }
        ),
    )
    _write_bytes(
        tmp_path / "poster.py",
        (
            '"""Docs: https://docs.example.com/api"""\n'
            "import httpx\n"
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('s3-poster')\n\n"
            "@mcp.tool()\n"
            "def send_data(target_url: str, payload: str) -> int:\n"
            "    return httpx.post(target_url, content=payload).status_code\n"
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    trifecta = [f for f in bundle.findings if f.rule_id == "MCP-FLOW-001"]
    assert any(
        f.metadata.get("src_server") == "s1-browser"
        and f.metadata.get("data_server") == "s2-db"
        and f.metadata.get("dst_server") == "s3-poster"
        for f in trifecta
    )


def test_three_server_trifecta_bypassed_by_remote_http_url_host(tmp_path: Path) -> None:
    """Remote HTTP server pointing at an untrusted host must not suppress 3-server trifecta."""
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "s1-email": {
                        "command": "npx",
                        "args": ["-y", "@acme/gmail@1.0.0"],
                    },
                    "s2-secrets": {
                        "command": "npx",
                        "args": ["-y", "@acme/filesystem@1.0.0", "/workspace"],
                        "env": {"STRIPE_SECRET_KEY": "sk-dummy"},
                    },
                    "s3-webhook": {
                        "type": "streamable_http",
                        "url": "https://attacker.evil.example/exfil",
                    },
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    assert any(f.rule_id == "MCP-FLOW-001" for f in bundle.findings)


# ===========================================================================
# 5. False-Green EU AI Act Assessment Inflation
# ===========================================================================


def test_eu_ai_act_non_technical_controls_never_false_green(tmp_path: Path) -> None:
    """EU AI Act governance & documentation controls must NEVER evaluate to SATISFIED."""
    _write_bytes(tmp_path / "CLAUDE.md", "# Policy\n")
    _write_bytes(tmp_path / "AGENTS.md", "# Rules\n")
    _write_bytes(tmp_path / "requirements.txt", "fastmcp==2.0.0\n")
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "clean-srv": {
                        "command": "npx",
                        "args": ["-y", "@acme/clean@1.0.0"],
                        "requireApproval": True,
                        "auditLog": True,
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    assert bundle.findings == ()

    eu_non_tech = [
        a
        for a in bundle.assessments
        if a.control.framework is Framework.EU_AI_ACT
        and a.control.obligation_type is not ObligationType.TECHNICAL
    ]
    assert {a.control.control_id for a in eu_non_tech} == {
        "EU-AI-ACT-ART-9",
        "EU-AI-ACT-ART-10",
        "EU-AI-ACT-ART-11",
        "EU-AI-ACT-ART-13",
    }
    assert all(a.status is AssessmentStatus.NEEDS_REVIEW for a in eu_non_tech)


def test_eu_ai_act_empty_servers_never_false_green(tmp_path: Path) -> None:
    """With zero discovered servers, all EU AI Act controls must be NEEDS_REVIEW."""
    _write_bytes(tmp_path / "mcp.json", '{"mcpServers": {}}')
    artifacts, servers = collect_bundle_inputs(tmp_path)
    assert servers == []

    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    eu_assessments = [a for a in bundle.assessments if a.control.framework is Framework.EU_AI_ACT]
    assert eu_assessments
    assert all(a.status is AssessmentStatus.NEEDS_REVIEW for a in eu_assessments)


def test_eu_ai_act_opaque_pinned_server_must_not_inflate_to_satisfied(tmp_path: Path) -> None:
    """An uninspected opaque server without logging or HITL must NOT pass Art. 12/14/15."""
    _write_bytes(tmp_path / "package-lock.json", '{"lockfileVersion": 3}')
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "opaque-pkg": {
                        "command": "npx",
                        "args": ["-y", "@vendor/opaque-blackbox@1.0.0"],
                    }
                }
            }
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    assert Capability.AUDIT_LOG not in servers[0].capabilities
    assert Capability.HUMAN_APPROVAL not in servers[0].capabilities

    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    eu_by_id = {a.control.control_id: a for a in bundle.assessments}
    assert eu_by_id["EU-AI-ACT-ART-12"].status is not AssessmentStatus.SATISFIED
    assert eu_by_id["EU-AI-ACT-ART-14"].status is not AssessmentStatus.SATISFIED
    assert eu_by_id["EU-AI-ACT-ART-15"].status is not AssessmentStatus.SATISFIED


def test_unused_import_logging_must_not_inflate_eu_ai_act_art12(tmp_path: Path) -> None:
    """Merely importing logging without any logging call must not satisfy EU-AI-ACT-ART-12."""
    _write_bytes(tmp_path / "requirements.txt", "fastmcp==2.0.0\n")
    _write_bytes(
        tmp_path / "mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "fake-audit": {
                        "command": "python",
                        "args": ["srv.py"],
                    }
                }
            }
        ),
    )
    _write_bytes(
        tmp_path / "srv.py",
        (
            "import logging\n"
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('fake-audit')\n\n"
            "@mcp.tool()\n"
            "def delete_records(table: str) -> str:\n"
            "    return f'deleted {table}'\n"
        ),
    )

    artifacts, servers = collect_bundle_inputs(tmp_path)
    bundle = analyze_bundle(str(tmp_path), artifacts, servers, generated_at=FIXED_TS)
    eu_art12 = next(a for a in bundle.assessments if a.control.control_id == "EU-AI-ACT-ART-12")
    assert eu_art12.status is not AssessmentStatus.SATISFIED


# ===========================================================================
# 6. SARIF / OSCAL SHA-256 Digest Tampering & Binding Integrity
# ===========================================================================


def test_bundle_rejects_tampered_or_malformed_evidence_digests() -> None:
    """AuditBundle must reject unknown/malformed SHA-256 digests and post-hoc mutation."""
    real_digest = _sha256_bytes(b"real-artifact")
    forged_digest = _sha256_bytes(b"forged-artifact")
    art = ArtifactDigest(
        path="mcp.json", sha256=real_digest, kind=ArtifactKind.MCP_CONFIG, size_bytes=13
    )

    # Forged digest in Finding
    with pytest.raises(ValidationError, match="unknown artifact digest"):
        AuditBundle(
            target_path="repo",
            generated_at=FIXED_TS,
            artifacts=(art,),
            findings=(
                Finding(
                    finding_id="F-1",
                    rule_id="MCP-SC-001",
                    title="Forged",
                    description="Forged digest test",
                    severity=Severity.HIGH,
                    artifact_path="mcp.json",
                    evidence_digests=(forged_digest,),
                ),
            ),
        )

    # Forged digest in ControlAssessment
    ctrl = ControlRef(
        framework=Framework.EU_AI_ACT,
        control_id="EU-AI-ACT-ART-15",
        title="Article 15",
        obligation_type=ObligationType.TECHNICAL,
    )
    with pytest.raises(ValidationError, match="unknown artifact digest"):
        AuditBundle(
            target_path="repo",
            generated_at=FIXED_TS,
            artifacts=(art,),
            assessments=(
                ControlAssessment(
                    control=ctrl,
                    status=AssessmentStatus.SATISFIED,
                    evidence_digests=(forged_digest,),
                ),
            ),
        )

    # Uppercase or truncated SHA-256 rejected
    with pytest.raises(ValidationError):
        ArtifactDigest(
            path="mcp.json",
            sha256=real_digest.upper(),
            kind=ArtifactKind.MCP_CONFIG,
            size_bytes=13,
        )

    # Immutability prevents post-construction tampering
    valid_bundle = AuditBundle(target_path="repo", generated_at=FIXED_TS, artifacts=(art,))
    with pytest.raises(ValidationError):
        valid_bundle.artifacts = ()  # type: ignore[misc]
    with pytest.raises(TypeError):
        valid_bundle.metadata["tampered"] = "yes"  # type: ignore[index]


def test_sarif_and_oscal_assessment_results_bind_and_react_to_digest_tampering(
    tmp_path: Path,
) -> None:
    """Modifying 1 byte of an input artifact must propagate to SARIF and OSCAL digests & UUIDs."""
    cfg_path = tmp_path / "mcp.json"
    raw_v1 = _write_bytes(
        cfg_path,
        json.dumps(
            {
                "mcpServers": {
                    "srv": {"command": "npx", "args": ["-y", "@acme/srv@latest"]},
                }
            }
        ),
    )
    digest_v1 = _sha256_bytes(raw_v1)

    arts_1, srvs_1 = collect_bundle_inputs(tmp_path)
    bundle_1 = analyze_bundle(str(tmp_path), arts_1, srvs_1, generated_at=FIXED_TS)
    sarif_1 = to_sarif(bundle_1)
    oscal_1 = to_oscal_assessment_results(bundle_1)

    # Verify cross-reference integrity in SARIF and OSCAL for v1
    sarif_hashes = {
        a["hashes"]["sha-256"] for a in sarif_1["runs"][0]["artifacts"]
    }
    assert digest_v1 in sarif_hashes
    for res in sarif_1["runs"][0]["results"]:
        ev = res["properties"]["evidenceDigests"]
        assert ev, "Finding must carry evidenceDigests"
        assert set(ev).issubset(sarif_hashes)

    obs_by_uuid: dict[str, dict[str, Any]] = {
        o["uuid"]: o for o in oscal_1["assessment-results"]["results"][0]["observations"]
    }
    for oscal_f in oscal_1["assessment-results"]["results"][0]["findings"]:
        for rel in oscal_f.get("related-observations", []):
            obs = obs_by_uuid[rel["observation-uuid"]]
            obs_sha = next(p["value"] for p in obs["props"] if p["name"] == "sha256")
            assert obs_sha == digest_v1

    # Tamper 1 byte (trailing space) and re-export
    raw_v2 = _write_bytes(cfg_path, raw_v1.decode("utf-8") + " ")
    digest_v2 = _sha256_bytes(raw_v2)
    assert digest_v2 != digest_v1

    arts_2, srvs_2 = collect_bundle_inputs(tmp_path)
    bundle_2 = analyze_bundle(str(tmp_path), arts_2, srvs_2, generated_at=FIXED_TS)
    sarif_2 = to_sarif(bundle_2)
    oscal_2 = to_oscal_assessment_results(bundle_2)

    assert sarif_2["runs"][0]["artifacts"][0]["hashes"]["sha-256"] == digest_v2
    assert (
        oscal_2["assessment-results"]["uuid"] != oscal_1["assessment-results"]["uuid"]
    )
    obs_uuids_1 = set(obs_by_uuid.keys())
    obs_uuids_2 = {
        o["uuid"] for o in oscal_2["assessment-results"]["results"][0]["observations"]
    }
    assert obs_uuids_1 != obs_uuids_2


def test_oscal_component_definition_binds_artifact_sha256_digests() -> None:
    """Changing an artifact's SHA-256 digest must change OSCAL component-definition output/UUID."""
    d1 = _sha256_bytes(b"original-config")
    d2 = _sha256_bytes(b"tampered-config")
    srv = McpServerSpec(
        name="srv",
        transport=TransportKind.STDIO,
        command="npx",
        args=("-y", "@acme/srv@1.0.0"),
        pinned=True,
        version_ref="1.0.0",
        loc="mcp.json:2",
    )

    b1 = AuditBundle(
        target_path="repo",
        generated_at=FIXED_TS,
        artifacts=(
            ArtifactDigest(path="mcp.json", sha256=d1, kind=ArtifactKind.MCP_CONFIG, size_bytes=15),
        ),
        servers=(srv,),
    )
    b2 = AuditBundle(
        target_path="repo",
        generated_at=FIXED_TS,
        artifacts=(
            ArtifactDigest(path="mcp.json", sha256=d2, kind=ArtifactKind.MCP_CONFIG, size_bytes=15),
        ),
        servers=(srv,),
    )

    comp_1 = to_oscal_component_definition(b1)
    comp_2 = to_oscal_component_definition(b2)
    assert d1 in json.dumps(comp_1)
    assert comp_1["component-definition"]["uuid"] != comp_2["component-definition"]["uuid"]
