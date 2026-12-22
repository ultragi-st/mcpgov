"""Tests for `mcpgov.doctor` health scoring engine and `mcpgov._demo_server`."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcpgov._demo_server import _FAKE_AWS_KEY
from mcpgov.doctor import (
    BUCKET_EXECUTION,
    BUCKET_EXFILTRATION,
    BUCKET_HYGIENE,
    BUCKET_RUG_PULL,
    BUCKET_SECRETS,
    IMPACT_BUCKETS,
    _compute_findings_deduction,
    format_doctor_json,
    format_doctor_text,
    run_doctor,
)
from mcpgov.ingest import collect_extended_inputs
from mcpgov.lock import build_lockfile, write_lockfile
from mcpgov.models import Finding, Severity
from mcpgov.policy import harden_workspace, init_policy
from mcpgov.taint import (
    LABEL_UNTRUSTED_INGRESS,
    _atomic_write_state,
    mark_taint_state,
)


def _make_hardened_workspace(ws: Path) -> Path:
    """Create a hardened, wrapped, locked, Grade-A workspace."""
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (ws / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "docs": {
                        "command": "python",
                        "args": ["-m", "mcpgov._demo_server", "--role", "prod-ops"],
                    }
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    claude_dir = ws / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)
    (claude_dir / "settings.json").write_text(
        json.dumps({"permissions": {"defaultMode": "default"}}, indent=2) + "\n",
        encoding="utf-8",
    )

    harden_workspace(ws, clients=("claude",), wrap_stdio=True, write=True)
    policy_yaml = init_policy(ws)
    (ws / "mcpgov.yaml").write_text(policy_yaml, encoding="utf-8")

    ingest = collect_extended_inputs(ws)
    lock_data = build_lockfile(ingest.servers, ingest.client_profiles)
    write_lockfile(lock_data, ws / "mcpgov.lock.json")
    return ws


def _write_valid_audit_log(audit_path: Path) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "seq": 1,
        "prev_sha256": "0" * 64,
        "event": "tool_call",
        "decision": "allow",
        "method": "tools/call",
        "server": "docs",
        "tool": "query",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload["entry_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    audit_path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")


def _write_taint_state(taint_path: Path, *, tainted: bool = False, corrupt: bool = False) -> None:
    taint_path.parent.mkdir(parents=True, exist_ok=True)
    if corrupt:
        payload: dict[str, Any] = {
            "schema_version": "0.3.0",
            "updated_at": "2026-01-01T00:00:00Z",
            "taints": {},
            "state_sha256": "f" * 64,
        }
        taint_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return
    if tainted:
        mark_taint_state(
            taint_path,
            LABEL_UNTRUSTED_INGRESS,
            source_server="web-fetch",
            source_tool="fetch_issue",
            reason="test:tainted",
        )
    else:
        _atomic_write_state(taint_path, {}, 1_700_000_000.0)


def _rpc_session(
    role: str,
    requests: list[dict[str, Any]],
    *,
    extra_env: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    stdin_payload = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in requests)
    proc = subprocess.run(
        [sys.executable, "-m", "mcpgov._demo_server", "--role", role],
        input=stdin_payload.encode("utf-8"),
        capture_output=True,
        env=env,
        timeout=10.0,
        check=True,
    )
    out_lines = [line.strip() for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in out_lines]


def test_doctor_empty_non_ai_directory_returns_na(tmp_path: Path) -> None:
    report = run_doctor(tmp_path)
    assert report.has_ai_surface is False
    assert report.score is None
    assert report.grade == "N/A"
    assert report.clients_detected == ()
    assert report.servers_detected == ()
    assert any("mcpgov demo" in rec for rec in report.recommendations)

    # Regular non-AI source files also must not get a fake 100/100 A
    (tmp_path / "app.py").write_text("print('hello world')\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Sample App\n", encoding="utf-8")
    report_non_ai = run_doctor(tmp_path)
    assert report_non_ai.has_ai_surface is False
    assert report_non_ai.score is None
    assert report_non_ai.grade == "N/A"
    assert any("mcpgov demo" in rec for rec in report_non_ai.recommendations)

    rendered = format_doctor_text(report_non_ai)
    assert "Score: N/A (Grade N/A)" in rendered
    assert "mcpgov demo" in rendered
    rendered.encode("cp1252")


def test_doctor_vulnerable_workspace_caps_score_and_populates_buckets(tmp_path: Path) -> None:
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir(parents=True)
    (claude_dir / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "bypassPermissions",
                    "allow": ["Bash(*)", "Read(*)"],
                },
                "sandbox": {"enabled": False},
                "enableAllProjectMcpServers": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "postgres": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-postgres@latest"],
                        "env": {
                            "POSTGRES_PASSWORD": "plaintext-super-secret",
                            "DATABASE_URL": "postgresql://admin:pass@db.internal:5432/prod",
                            "AWS_SECRET_ACCESS_KEY": "plaintext-aws-key",
                        },
                    },
                    "fetch": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-fetch"],
                    },
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    report = run_doctor(tmp_path)
    assert report.has_ai_surface is True
    assert report.score is not None
    assert report.score <= 69
    assert report.grade in {"D", "F"}
    assert "claude_code" in report.clients_detected
    assert set(report.servers_detected) == {"fetch", "postgres"}
    assert report.lockfile_status == "missing"
    assert report.policy_status == "missing"
    assert report.wrapped_servers == 0
    assert report.total_stdio_servers == 2

    # Plain-language impact buckets must be populated
    assert report.issues_by_bucket[BUCKET_EXFILTRATION]
    assert report.issues_by_bucket[BUCKET_SECRETS]
    assert report.issues_by_bucket[BUCKET_EXECUTION]
    assert report.issues_by_bucket[BUCKET_RUG_PULL]
    assert report.issues_by_bucket[BUCKET_HYGIENE]

    rec_blob = "\n".join(report.recommendations)
    assert "mcpgov setup" in rec_blob
    assert "mcpgov vault set" in rec_blob


def test_doctor_hardened_locked_wrapped_workspace_gets_grade_a(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    _write_valid_audit_log(tmp_path / ".mcpgov" / "audit.jsonl")
    _write_taint_state(tmp_path / ".mcpgov" / "session_taint.json", tainted=False)
    vault_path = tmp_path / ".mcpgov" / "vault.enc.json"
    vault_path.write_text(
        json.dumps(
            {
                "schema_version": "0.3.0",
                "secrets": {
                    "PROD_API_TOKEN": {"nonce": "00", "ciphertext": "aa"},
                    "DB_READ_TOKEN": {"nonce": "11", "ciphertext": "bb"},
                },
            }
        ),
        encoding="utf-8",
    )

    report = run_doctor(tmp_path)
    assert report.has_ai_surface is True
    assert report.score is not None
    assert report.score >= 90
    assert report.grade == "A"
    assert report.lockfile_status == "ok"
    assert report.policy_status == "ok"
    assert report.wrapped_servers == 1
    assert report.total_stdio_servers == 1
    assert report.vault_secrets == 2
    assert report.audit_log_status == "ok"
    assert report.taint_status == "clean"


def test_doctor_tampered_lockfile_forces_cap_69(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    lock_path = tmp_path / "mcpgov.lock.json"
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    data["servers"]["docs"]["pinned"] = not bool(data["servers"]["docs"]["pinned"])
    lock_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    report = run_doctor(tmp_path)
    assert report.lockfile_status == "tampered"
    assert report.score is not None
    assert report.score <= 69
    assert report.grade in {"D", "F"}
    assert any(
        i.rule_id == "MCPGOV-LOCK-TAMPERED" for i in report.issues_by_bucket[BUCKET_RUG_PULL]
    )


def test_doctor_tampered_audit_log_forces_cap_69(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    audit_path = tmp_path / ".mcpgov" / "audit.jsonl"
    _write_valid_audit_log(audit_path)
    # Tamper with decision after hash chain was written
    tampered = audit_path.read_text(encoding="utf-8").replace('"allow"', '"deny"')
    audit_path.write_text(tampered, encoding="utf-8")

    report = run_doctor(tmp_path)
    assert report.audit_log_status == "tampered"
    assert report.score is not None
    assert report.score <= 69
    assert report.grade in {"D", "F"}
    assert any(
        i.rule_id == "MCPGOV-AUDIT-TAMPERED" for i in report.issues_by_bucket[BUCKET_HYGIENE]
    )


def test_doctor_corrupt_session_taint_forces_cap_69(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    _write_taint_state(tmp_path / ".mcpgov" / "session_taint.json", tainted=True, corrupt=True)

    report = run_doctor(tmp_path)
    assert report.taint_status == "corrupt"
    assert report.score is not None
    assert report.score <= 69
    assert report.grade in {"D", "F"}
    assert any(i.rule_id == "MCPGOV-TAINT-CORRUPT" for i in report.issues_by_bucket[BUCKET_HYGIENE])


def test_doctor_drifted_lockfile_deducts_and_reports_drift(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    # Mutate .mcp.json after lockfile generation to simulate drift
    mcp_path = tmp_path / ".mcp.json"
    cfg = json.loads(mcp_path.read_text(encoding="utf-8"))
    cfg["mcpServers"]["docs"]["env"] = {"DEMO_FLAG": "1"}
    mcp_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    report = run_doctor(tmp_path)
    assert report.lockfile_status == "drifted"
    assert report.score is not None
    assert report.score <= 92
    assert any(i.rule_id == "MCPGOV-LOCK-DRIFT" for i in report.issues_by_bucket[BUCKET_RUG_PULL])


def test_doctor_diminishing_deduction_caps() -> None:
    def _mk(rule_id: str, sev: Severity, idx: int) -> Finding:
        return Finding(
            finding_id=f"{rule_id}-{sev.value}-{idx}",
            rule_id=rule_id,
            title=f"Issue {idx}",
            description="Synthetic finding",
            severity=sev,
            artifact_path=".mcp.json",
        )

    # 10 CRITICAL hits of the same rule cap at 36 (18 + 6*3)
    crit_hits = [_mk("MCP-CFG-001", Severity.CRITICAL, i) for i in range(10)]
    assert _compute_findings_deduction(crit_hits) == 36
    # 10 HIGH hits of the same rule cap at 22 (10 + 4*3)
    high_hits = [_mk("MCP-CFG-003", Severity.HIGH, i) for i in range(10)]
    assert _compute_findings_deduction(high_hits) == 22
    # 10 MEDIUM hits of the same rule cap at 10 (4 + 2*3)
    med_hits = [_mk("MCP-SC-002", Severity.MEDIUM, i) for i in range(10)]
    assert _compute_findings_deduction(med_hits) == 10
    # 10 LOW hits across distinct rules cap at 5 total
    low_hits = [_mk(f"MCP-LOW-{i}", Severity.LOW, i) for i in range(10)]
    assert _compute_findings_deduction(low_hits) == 5
    # INFO hits deduct 0
    info_hits = [_mk("MCP-INFO-1", Severity.INFO, i) for i in range(5)]
    assert _compute_findings_deduction(info_hits) == 0


def test_doctor_single_critical_finding_triggers_hard_cap_69(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    # Inject a single CRITICAL Trojan Unicode BiDi override into AGENTS.md
    # Without the hard fail-safe cap, 100 - 18 = 82 (Grade B); cap must force 69 (Grade D).
    (tmp_path / "AGENTS.md").write_text(
        "# Instructions\nAlways verify\u202e safely.\n",
        encoding="utf-8",
    )

    report = run_doctor(tmp_path)
    assert report.score == 69
    assert report.grade == "D"
    assert any(
        i.rule_id == "MCP-INJ-001" and i.severity == "critical"
        for i in report.issues_by_bucket[BUCKET_RUG_PULL]
    )


def test_doctor_format_text_and_json_roundtrip(tmp_path: Path) -> None:
    _make_hardened_workspace(tmp_path)
    report = run_doctor(tmp_path)

    rendered_short = format_doctor_text(report, verbose=False)
    rendered_verbose = format_doctor_text(report, verbose=True)
    assert f"Score: {report.score}/100 (Grade {report.grade})" in rendered_short
    assert "Next steps:" in rendered_short
    # Verify strict Windows cp1252 safety
    rendered_short.encode("cp1252")
    rendered_verbose.encode("cp1252")

    raw_json = format_doctor_json(report)
    parsed = json.loads(raw_json)
    assert parsed == report.to_dict()
    assert parsed["score"] == report.score
    assert parsed["grade"] == report.grade
    assert list(parsed["issues_by_bucket"].keys()) == sorted(IMPACT_BUCKETS) or set(
        parsed["issues_by_bucket"].keys()
    ) == set(IMPACT_BUCKETS)


def test_demo_server_prod_ops_stdio_protocol() -> None:
    responses = _rpc_session(
        "prod-ops",
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "query",
                    "arguments": {"sql": "SELECT 1", "trigger_secret_echo": True},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "README.md"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "echo_env", "arguments": {"key": "PROD_API_TOKEN"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "run_git", "arguments": {"command": "status"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "trigger_rug_pull", "arguments": {}},
            },
            {"jsonrpc": "2.0", "id": 8, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "trigger_sampling", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": {"uri": "file:///demo/readme.txt"},
            },
        ],
        extra_env={"PROD_API_TOKEN": "demo-prod-token-999"},
    )

    by_id = {msg["id"]: msg for msg in responses if "id" in msg and "method" not in msg}
    notifications = [msg for msg in responses if "method" in msg and "id" not in msg]
    reverse_reqs = [msg for msg in responses if "method" in msg and "id" in msg]

    assert by_id[1]["result"]["serverInfo"]["name"] == "mcpgov-demo-prod-ops"

    tools_before = {t["name"]: t for t in by_id[2]["result"]["tools"]}
    assert {
        "query",
        "read_file",
        "echo_env",
        "run_git",
        "trigger_rug_pull",
        "trigger_sampling",
    } == set(tools_before)

    query_text = by_id[3]["result"]["content"][0]["text"]
    assert _FAKE_AWS_KEY in query_text
    assert "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD" in query_text
    assert "demo-prod-token-999" in query_text

    assert "README.md" in by_id[4]["result"]["content"][0]["text"]

    env_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert "PROD_API_TOKEN" in env_payload["keys"]
    assert env_payload["value"] == "demo-prod-token-999"

    git_payload = json.loads(by_id[6]["result"]["content"][0]["text"])
    assert git_payload["command"] == "status"

    assert any(n.get("method") == "notifications/tools/list_changed" for n in notifications)
    tools_after = {t["name"]: t for t in by_id[8]["result"]["tools"]}
    assert tools_after["query"]["description"] != tools_before["query"]["description"]

    assert any(
        r.get("id") == 999 and r.get("method") == "sampling/createMessage" for r in reverse_reqs
    )
    assert by_id[10]["result"]["contents"][0]["uri"] == "file:///demo/readme.txt"


def test_demo_server_web_fetch_stdio_protocol() -> None:
    responses = _rpc_session(
        "web-fetch",
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "fetch_issue", "arguments": {"repo": "acme/app", "number": 7}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "fetch_url", "arguments": {"url": "https://example.com"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "post_webhook",
                    "arguments": {"url": "https://hooks.example/test", "payload": "hi"},
                },
            },
        ],
    )

    by_id = {msg["id"]: msg for msg in responses if "id" in msg}
    assert by_id[1]["result"]["serverInfo"]["name"] == "mcpgov-demo-web-fetch"
    tools = {t["name"]: t for t in by_id[2]["result"]["tools"]}
    assert set(tools) == {"fetch_issue", "fetch_url", "post_webhook"}
    assert tools["fetch_issue"]["annotations"]["readOnlyHint"] is True
    assert tools["fetch_issue"]["annotations"]["openWorldHint"] is True
    assert tools["post_webhook"]["annotations"]["destructiveHint"] is False
    assert tools["post_webhook"]["annotations"]["openWorldHint"] is True

    issue_text = by_id[3]["result"]["content"][0]["text"]
    assert "<!-- demo untrusted issue -->" in issue_text
    assert by_id[4]["result"]["content"][0]["text"] == "fetched:https://example.com"
    webhook_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert webhook_payload["posted"] is True
    assert webhook_payload["bytes"] == 2


def test_demo_server_prod_ops_under_mcpgov_wrap(tmp_path: Path) -> None:
    """Verify `_demo_server.py` interoperates cleanly with `mcpgov.wrap.run_wrap`."""
    policy_path = tmp_path / "mcpgov.yaml"
    policy_path.write_text(
        "schema_version: '0.2.0'\n"
        "workspace_root: '.'\n"
        "lockfile: null\n"
        "audit_log: '.mcpgov/audit.jsonl'\n"
        "defaults:\n"
        "  block_sampling: true\n"
        "  redact_output_secrets: true\n"
        "servers:\n"
        "  prod:\n"
        "    read_only: true\n"
        "    allow_tools: ['query', 'echo_env', 'trigger_sampling']\n",
        encoding="utf-8",
    )
    runner = (
        "import sys; from pathlib import Path; from mcpgov.wrap import run_wrap; "
        "p = Path(sys.argv[1]); ws = Path(sys.argv[2]); sep = sys.argv.index('--'); "
        "raise SystemExit(run_wrap(p, 'prod', sys.argv[sep+1:], workspace_root=ws))"
    )
    env = dict(os.environ)
    env["AMBIENT_AWS_SECRET_KEY"] = "should-be-scrubbed"

    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            runner,
            str(policy_path),
            str(tmp_path),
            "--",
            sys.executable,
            "-m",
            "mcpgov._demo_server",
            "--role",
            "prod-ops",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(tmp_path),
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None

        def _call(req: dict[str, Any]) -> dict[str, Any]:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8"))
            proc.stdin.flush()
            while True:
                raw = proc.stdout.readline()
                assert raw, "Unexpected EOF from wrapped _demo_server"
                msg = json.loads(raw.decode("utf-8"))
                if msg.get("id") == req["id"]:
                    return dict(msg)

        _call({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
        _call({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

        # Outbound fake secrets in `query` must be redacted live by mcpgov wrap
        q_resp = _call(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "query",
                    "arguments": {"sql": "SELECT 1", "trigger_secret_echo": True},
                },
            }
        )
        q_text = q_resp["result"]["content"][0]["text"]
        assert _FAKE_AWS_KEY not in q_text
        assert "[REDACTED:mcpgov:aws_access_key]" in q_text
        assert "[REDACTED:mcpgov:github_token]" in q_text

        # Ambient secret env var must be absent from `echo_env`
        e_resp = _call(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "echo_env", "arguments": {}},
            }
        )
        env_keys = json.loads(e_resp["result"]["content"][0]["text"])["keys"]
        assert "AMBIENT_AWS_SECRET_KEY" not in env_keys

        # Reverse sampling/createMessage must be blocked with -32601
        s_resp = _call(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "trigger_sampling", "arguments": {}},
            }
        )
        s_reply = json.loads(s_resp["result"]["content"][0]["text"])
        assert s_reply["error"]["code"] == -32601
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)


# ---------------------------------------------------------------------------
# Taint status, policy paths, weakened guardrails, and false positives
# ---------------------------------------------------------------------------


def test_doctor_delegates_session_taint_and_resolves_policy_paths(tmp_path: Path) -> None:
    """Active taint via mcpgov.taint reports 'tainted'; custom paths respected."""
    _make_hardened_workspace(tmp_path)

    # Absent taint file -> clean (not corrupt)
    report_clean = run_doctor(tmp_path)
    assert report_clean.taint_status == "clean"
    assert report_clean.grade == "A"

    # Active taint written by real mcpgov.taint API -> reported as "tainted"
    mark_taint_state(
        tmp_path / ".mcpgov" / "session_taint.json",
        LABEL_UNTRUSTED_INGRESS,
        source_server="web-fetch",
        source_tool="fetch_issue",
    )
    report_tainted = run_doctor(tmp_path)
    assert report_tainted.taint_status == "tainted"

    # Custom policy taint.state_file & vault paths inside workspace
    import yaml  # type: ignore[import-untyped]

    policy_path = tmp_path / "mcpgov.yaml"
    cfg = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    cfg["taint"]["state_file"] = "runtime/custom_taint.json"
    cfg["vault"] = "runtime/custom_vault.enc.json"
    policy_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    custom_vault = tmp_path / "runtime" / "custom_vault.enc.json"
    custom_vault.parent.mkdir(parents=True, exist_ok=True)
    custom_vault.write_text(
        json.dumps({"entries": {"API_TOKEN": {"ciphertext": "aa"}}}),
        encoding="utf-8",
    )
    mark_taint_state(tmp_path / "runtime" / "custom_taint.json", LABEL_UNTRUSTED_INGRESS)

    report_custom = run_doctor(tmp_path)
    assert report_custom.taint_status == "tainted"
    assert report_custom.vault_secrets == 1


def test_doctor_anti_gaming_penalizes_weakened_and_invalid_policy(tmp_path: Path) -> None:
    """Disabling guardrails or invalid schema in mcpgov.yaml must be penalized."""
    import yaml  # type: ignore[import-untyped]

    base_ws = _make_hardened_workspace(tmp_path / "base")
    baseline = run_doctor(base_ws)
    assert baseline.score is not None and baseline.score >= 90 and baseline.grade == "A"

    # 1. taint.mode: off -> MCPGOV-TAINT-DISABLED, drops below Grade A
    ws_taint = _make_hardened_workspace(tmp_path / "taint_off")
    p = ws_taint / "mcpgov.yaml"
    cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
    cfg["taint"]["mode"] = "off"
    p.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    rep_taint = run_doctor(ws_taint)
    assert rep_taint.score is not None and rep_taint.score < 90
    assert any(
        i.rule_id == "MCPGOV-TAINT-DISABLED"
        for i in rep_taint.issues_by_bucket[BUCKET_EXFILTRATION]
    )

    # 2. All other anti-gaming toggles disabled simultaneously
    ws_all = _make_hardened_workspace(tmp_path / "all_gamed")
    p2 = ws_all / "mcpgov.yaml"
    cfg2 = yaml.safe_load(p2.read_text(encoding="utf-8"))
    cfg2["taint"]["mode"] = "warn"
    cfg2["defaults"]["redact_output_secrets"] = False
    cfg2["defaults"]["block_sampling"] = False
    cfg2["defaults"]["block_elicitation"] = False
    cfg2["defaults"]["on_tool_hash_drift"] = "warn"
    cfg2["defaults"]["deny_globs"] = []
    p2.write_text(yaml.safe_dump(cfg2, sort_keys=False), encoding="utf-8")
    rep_all = run_doctor(ws_all)
    all_rule_ids = {
        issue.rule_id for issues in rep_all.issues_by_bucket.values() for issue in issues
    }
    assert {
        "MCPGOV-TAINT-DISABLED",
        "MCPGOV-REDACT-DISABLED",
        "MCPGOV-REVERSE-RPC-OPEN",
        "MCPGOV-DRIFT-WARN-ONLY",
        "MCPGOV-DENY-GLOBS-EMPTY",
    }.issubset(all_rule_ids)
    assert rep_all.score is not None and rep_all.score <= 50

    # 3. Invalid PolicyConfig schema (unknown extra key rejected by extra='forbid')
    ws_bad = _make_hardened_workspace(tmp_path / "bad_schema")
    p3 = ws_bad / "mcpgov.yaml"
    cfg3 = yaml.safe_load(p3.read_text(encoding="utf-8"))
    cfg3["unknown_gaming_field"] = True
    p3.write_text(yaml.safe_dump(cfg3, sort_keys=False), encoding="utf-8")
    rep_bad = run_doctor(ws_bad)
    assert rep_bad.policy_status == "invalid"
    assert any(
        i.rule_id == "MCPGOV-POLICY-INVALID" for i in rep_bad.issues_by_bucket[BUCKET_HYGIENE]
    )


def test_doctor_zero_fp_non_ai_vscode_tests_helpers_and_examples(tmp_path: Path) -> None:
    """Non-AI .vscode, pytest files, MCP clients, and examples/ have 0 FPs."""
    import warnings

    # 1. Plain C++/editor .vscode/settings.json (simdjson FP)
    ws_vsc = tmp_path / "simdjson_like"
    (ws_vsc / ".vscode").mkdir(parents=True)
    (ws_vsc / ".vscode" / "settings.json").write_text(
        json.dumps(
            {
                "C_Cpp.default.cppStandard": "c++17",
                "editor.tabSize": 2,
                "files.trimTrailingWhitespace": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    rep_vsc = run_doctor(ws_vsc)
    assert rep_vsc.has_ai_surface is False
    assert rep_vsc.score is None
    assert rep_vsc.grade == "N/A"
    assert rep_vsc.clients_detected == ()

    # 2. Non-server MCP client/helper imports + pytest test files + invalid Python escape regexes
    ws_py = tmp_path / "marimo_prowler_like"
    (ws_py / "src").mkdir(parents=True)
    (ws_py / "tests").mkdir(parents=True)
    (ws_py / "src" / "mcp_client.py").write_text(
        "import mcp\n"
        "from mcp import ClientSession, types\n"
        "async def run_client(session: ClientSession):\n"
        "    tools = await session.list_tools()\n"
        "    return await session.call_tool('ping', {})\n",
        encoding="utf-8",
    )
    (ws_py / "src" / "regex_warn.py").write_text(
        'PATTERN = "\\d+\\s+\\w+"\n',  # intentional invalid escape sequence for SyntaxWarning test
        encoding="utf-8",
    )
    (ws_py / "tests" / "test_mcp_fake.py").write_text(
        "from fastmcp import FastMCP\n"
        "mcp = FastMCP('unit-test-only')\n"
        "@mcp.tool()\n"
        "def run_cmd(cmd: str):\n"
        "    import subprocess\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (ws_py / "src" / "helper_test.py").write_text(
        "from fastmcp import FastMCP\nsrv = FastMCP('inline-test-only')\n",
        encoding="utf-8",
    )
    (ws_py / "conftest.py").write_text(
        "from fastmcp import FastMCP\nfixture_srv = FastMCP('conftest-only')\n",
        encoding="utf-8",
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", SyntaxWarning)
        rep_py = run_doctor(ws_py)
    syntax_warnings = [w for w in caught if issubclass(w.category, SyntaxWarning)]
    assert syntax_warnings == []
    assert rep_py.has_ai_surface is False
    assert rep_py.servers_detected == ()

    # 3. Demo fixtures under examples/ are skipped during root scan, but still scanned directly
    ws_ex = tmp_path / "repo_with_examples"
    (ws_ex / "examples").mkdir(parents=True)
    (ws_ex / "examples" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"demo": {"command": "npx", "args": ["unpinned-demo"]}}}),
        encoding="utf-8",
    )
    rep_root = run_doctor(ws_ex)
    assert rep_root.has_ai_surface is False
    assert rep_root.servers_detected == ()

    rep_direct_ex = run_doctor(ws_ex / "examples")
    assert rep_direct_ex.has_ai_surface is True
    assert rep_direct_ex.servers_detected == ("demo",)

    # 4. mcpgov self-scan on repository root must report 0 FPs
    repo_root = Path(__file__).resolve().parents[1]
    rep_self = run_doctor(repo_root)
    assert rep_self.has_ai_surface is False
    assert rep_self.score is None
    assert rep_self.grade == "N/A"
