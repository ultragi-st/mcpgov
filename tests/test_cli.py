"""Tests for the mcpgov CLI and bundled examples."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from mcpgov.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "examples"


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "mcpgov" in captured.out


def test_audit_examples_writes_all_formats_and_detects_risks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "out"
    rc = main(
        [
            "audit",
            str(EXAMPLES_DIR),
            "--out",
            str(out_dir),
            "--format",
            "all",
            "--generated-at",
            "2026-01-15T12:00:00Z",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "mcpgov audit complete" in captured.out

    expected_files = [
        "bundle.json",
        "results.sarif.json",
        "oscal-assessment-results.json",
        "oscal-component-definition.json",
        "annex-iv.md",
    ]
    for name in expected_files:
        assert (out_dir / name).is_file(), f"Missing expected output file: {name}"

    bundle_data = json.loads((out_dir / "bundle.json").read_text(encoding="utf-8"))
    assert bundle_data["generated_at"] == "2026-01-15T12:00:00Z"
    rule_ids = {f["rule_id"] for f in bundle_data["findings"]}
    assert "MCP-SC-001" in rule_ids  # unpinned npx
    assert "MCP-CFG-002" in rule_ids  # cleartext HTTP/SSE
    assert "MCP-AST-001" in rule_ids  # subprocess shell=True
    assert "MCP-AST-003" in rule_ids  # programmatic egress
    assert "MCP-FLOW-001" in rule_ids  # lethal trifecta

    sarif = json.loads((out_dir / "results.sarif.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(bundle_data["findings"])

    oscal_ar = json.loads(
        (out_dir / "oscal-assessment-results.json").read_text(encoding="utf-8")
    )
    assert oscal_ar["assessment-results"]["metadata"]["oscal-version"] == "1.1.2"

    oscal_cd = json.loads(
        (out_dir / "oscal-component-definition.json").read_text(encoding="utf-8")
    )
    assert oscal_cd["component-definition"]["metadata"]["oscal-version"] == "1.1.2"

    annex_iv = (out_dir / "annex-iv.md").read_text(encoding="utf-8")
    assert "Annex IV" in annex_iv


def test_audit_stdout_json_and_deterministic_timestamp(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc1 = main(
        [
            "audit",
            str(EXAMPLES_DIR),
            "--format",
            "json",
            "--generated-at",
            "2026-02-01T00:00:00Z",
        ]
    )
    out1 = capsys.readouterr().out
    rc2 = main(
        [
            "audit",
            str(EXAMPLES_DIR),
            "--format",
            "json",
            "--generated-at",
            "2026-02-01T00:00:00Z",
        ]
    )
    out2 = capsys.readouterr().out
    assert rc1 == 0
    assert rc2 == 0
    assert out1 == out2
    parsed = json.loads(out1)
    assert parsed["schema_version"] == "1.0.0"


def test_audit_fail_on_threshold(tmp_path: Path) -> None:
    out_dir = tmp_path / "fail_out"
    rc_critical = main(
        [
            "audit",
            str(EXAMPLES_DIR),
            "--out",
            str(out_dir),
            "--fail-on",
            "critical",
            "--quiet",
        ]
    )
    assert rc_critical == 1

    rc_none = main(
        [
            "audit",
            str(EXAMPLES_DIR),
            "--out",
            str(out_dir),
            "--fail-on",
            "none",
            "--quiet",
        ]
    )
    assert rc_none == 0


def test_verify_valid_bundle_and_detects_tampering(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    workspace = tmp_path / "workspace"
    shutil.copytree(EXAMPLES_DIR, workspace)
    out_dir = tmp_path / "evidence"

    assert main(["audit", str(workspace), "--out", str(out_dir), "--quiet"]) == 0

    # Valid bundle + on-disk check passes
    rc_ok = main(["verify", str(out_dir / "bundle.json"), "--target", str(workspace)])
    assert rc_ok == 0
    assert "OK:" in capsys.readouterr().out

    # Directory shorthand also works
    assert main(["verify", str(out_dir), "--target", str(workspace), "--quiet"]) == 0

    # Tamper with an inspected file on disk -> verify must fail
    (workspace / "mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    rc_tampered = main(["verify", str(out_dir / "bundle.json"), "--target", str(workspace)])
    assert rc_tampered == 1
    assert "SHA-256 mismatch" in capsys.readouterr().err


def test_verify_rejects_corrupted_bundle_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad_bundle = tmp_path / "bundle.json"
    bad_bundle.write_text('{"schema_version": "1.0.0", "target_path": "."}', encoding="utf-8")
    rc = main(["verify", str(bad_bundle)])
    assert rc == 1
    assert "FAIL:" in capsys.readouterr().err


def test_graph_mermaid_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_mmd = main(["graph", str(EXAMPLES_DIR), "--format", "mermaid"])
    assert rc_mmd == 0
    mmd_out = capsys.readouterr().out
    assert mmd_out.startswith("flowchart LR")
    assert "web_research" in mmd_out
    assert "ops_shell" in mmd_out

    rc_json = main(["graph", str(EXAMPLES_DIR), "--format", "json"])
    assert rc_json == 0
    graph_data = json.loads(capsys.readouterr().out)
    assert len(graph_data["servers"]) >= 3
    assert len(graph_data["flow_edges"]) >= 1


def test_cli_error_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "does_not_exist"
    assert main(["audit", str(missing)]) == 2
    assert "does not exist" in capsys.readouterr().err

    assert main(["verify", str(missing)]) == 2
    assert "not found" in capsys.readouterr().err

    assert main(["audit", str(EXAMPLES_DIR), "--format", "json,sarif"]) == 2
    assert "require --out" in capsys.readouterr().err
