"""Comprehensive test suite for mcpgov v0.3.0 UX & CLI commands.

Covers `doctor`, `setup`, `demo`, `vault`, `taint`, and `wrap --vault/--taint-state`.
"""

from __future__ import annotations

import io
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from mcpgov import cli
from mcpgov.cli import build_parser, main
from mcpgov.policy import verify_audit_jsonl
from mcpgov.vault import ENV_VAULT_KEY
from mcpgov.wrap import _AuditChainWriter


def _make_vulnerable_workspace(ws: Path) -> Path:
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "pyproject.toml").write_text("[project]\nname = 'vuln'\n", encoding="utf-8")
    (ws / ".claude").mkdir(exist_ok=True)
    (ws / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "bypassPermissions",
                    "allow": ["Bash(*)"],
                },
                "enableAllProjectMcpServers": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (ws / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {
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
    return ws


# ---------------------------------------------------------------------------
# 1. mcpgov doctor
# ---------------------------------------------------------------------------


def test_cli_doctor_text_json_and_fail_below(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vuln = _make_vulnerable_workspace(tmp_path / "vuln")

    rc = main(["doctor", str(vuln)])
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "mcpgov doctor:" in out_text
    assert "Score:" in out_text
    assert "Impact Summary:" in out_text

    rc_json = main(["doctor", str(vuln), "--format", "json"])
    assert rc_json == 0
    data = json.loads(capsys.readouterr().out)
    assert data["has_ai_surface"] is True
    assert isinstance(data["score"], int)
    assert data["score"] < 70

    # --fail-below fails when score < threshold, passes when score >= threshold
    assert main(["doctor", str(vuln), "--fail-below", "80"]) == 1
    capsys.readouterr()
    assert main(["doctor", str(vuln), "--fail-below", "0"]) == 0
    capsys.readouterr()

    # Invalid --fail-below and missing target exit 2
    assert main(["doctor", str(vuln), "--fail-below", "101"]) == 2
    capsys.readouterr()
    assert main(["doctor", str(tmp_path / "does-not-exist")]) == 2
    capsys.readouterr()


def test_cli_doctor_empty_workspace_returns_na(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["doctor", str(empty), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["has_ai_surface"] is False
    assert data["score"] is None
    assert data["grade"] == "N/A"


# ---------------------------------------------------------------------------
# 2. mcpgov setup
# ---------------------------------------------------------------------------


def test_cli_setup_dry_run_and_non_tty_safety(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    vuln = _make_vulnerable_workspace(tmp_path / "ws")
    before_claude = (vuln / ".claude" / "settings.json").read_text(encoding="utf-8")
    before_mcp = (vuln / ".mcp.json").read_text(encoding="utf-8")

    # --dry-run modifies ZERO files
    rc_dry = main(["setup", str(vuln), "--dry-run", "--format", "json"])
    assert rc_dry == 0
    dry_report = json.loads(capsys.readouterr().out)
    assert dry_report["dry_run"] is True
    assert dry_report["gitignore_updated"] is False
    assert dry_report["lockfile_written"] is False
    assert not (vuln / "mcpgov.yaml").exists()
    assert not (vuln / "mcpgov.lock.json").exists()
    assert not (vuln / ".gitignore").exists()
    assert (vuln / ".claude" / "settings.json").read_text(encoding="utf-8") == before_claude
    assert (vuln / ".mcp.json").read_text(encoding="utf-8") == before_mcp

    # Non-TTY without --yes or --dry-run must exit 2 and modify ZERO files
    fake_stdin = io.StringIO("")
    monkeypatch.setattr("sys.stdin", fake_stdin)
    rc_no_yes = main(["setup", str(vuln)])
    assert rc_no_yes == 2
    err_text = capsys.readouterr().err
    assert "--yes" in err_text
    assert "--dry-run" in err_text
    assert not (vuln / "mcpgov.yaml").exists()


def test_cli_setup_yes_improves_score_is_idempotent_and_smart_detects_clients(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Workspace with ONLY .vscode/ + .mcp.json + uv.lock (no .claude/.codex/opencode)
    ws = tmp_path / "vscode_only"
    ws.mkdir()
    (ws / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (ws / ".vscode").mkdir()
    (ws / ".vscode" / "settings.json").write_text(
        json.dumps({"chat.tools.global.autoApprove": True, "editor.tabSize": 4}, indent=2) + "\n",
        encoding="utf-8",
    )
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

    rc = main(["setup", str(ws), "--yes", "--format", "json"])
    assert rc == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["dry_run"] is False
    assert rep["detected_clients"] == ["vscode"]
    assert rep["applied_clients"] == ["vscode"]
    assert rep["before_score"] is not None
    assert rep["after_score"] is not None
    assert rep["after_score"] > rep["before_score"]
    assert rep["after_grade"] == "A"
    assert rep["gitignore_updated"] is True
    assert rep["lockfile_written"] is True

    # Smart detection must NOT pollute unused client directories
    assert not (ws / ".claude").exists()
    assert not (ws / ".codex").exists()
    assert not (ws / "opencode.json").exists()

    # Required files exist
    assert (ws / "mcpgov.yaml").is_file()
    assert (ws / "mcpgov.lock.json").is_file()
    gitignore_text = (ws / ".gitignore").read_text(encoding="utf-8")
    assert ".mcpgov/session_taint.json" in gitignore_text
    assert ".mcpgov/session_taint.json.lock" in gitignore_text
    assert ".mcpgov/session_taint.lock" not in gitignore_text
    assert ".mcpgov/vault.key" in gitignore_text
    assert ".mcpgov/audit.jsonl" in gitignore_text
    assert ".mcpgov/audit.jsonl.lock" in gitignore_text
    assert "mcpgov.yaml" not in gitignore_text
    assert "mcpgov.lock.json" not in gitignore_text

    # Add a custom comment to mcpgov.yaml and re-run setup --yes -> must preserve mcpgov.yaml
    custom_marker = "# operator-custom-keep\n"
    policy_path = ws / "mcpgov.yaml"
    policy_path.write_text(
        custom_marker + policy_path.read_text(encoding="utf-8"), encoding="utf-8"
    )

    rc2 = main(["setup", str(ws), "--yes", "--format", "json"])
    assert rc2 == 0
    rep2 = json.loads(capsys.readouterr().out)
    assert "mcpgov.yaml" in rep2["preserved_files"]
    assert rep2["gitignore_updated"] is False
    assert rep2["lockfile_written"] is False
    assert custom_marker in policy_path.read_text(encoding="utf-8")
    assert gitignore_text.splitlines().count(".mcpgov/audit.jsonl") == 1
    assert gitignore_text.splitlines().count(".mcpgov/audit.jsonl.lock") == 1
    assert (ws / ".gitignore").read_text(encoding="utf-8") == gitignore_text

    # Doctor confirms Grade A after setup
    assert main(["doctor", str(ws), "--fail-below", "90"]) == 0
    capsys.readouterr()


# ---------------------------------------------------------------------------
# 3. mcpgov demo
# ---------------------------------------------------------------------------


def test_cli_demo_text_json_and_keep_temp(capsys: pytest.CaptureFixture[str]) -> None:
    rc_text = main(["demo"])
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "8/8 attacks neutralized" in text_out
    assert "SHA-256 chain: VALID" in text_out
    assert "Plaintext secret leaks: 0" in text_out
    # Must encode cleanly in Windows cp1252
    text_out.encode("cp1252")

    rc_json = main(["demo", "--format", "json", "--keep-temp"])
    assert rc_json == 0
    data = json.loads(capsys.readouterr().out)
    temp_dir = Path(data["temp_dir"])
    try:
        assert data["total_attacks"] == 8
        assert data["neutralized_count"] == 8
        assert data["all_neutralized"] is True
        assert data["audit_chain_valid"] is True
        assert data["audit_chain_errors"] == []
        assert data["secret_leaked"] is False
        assert data["audit_log_entries"] >= 10
        assert data["total_elapsed_ms"] < 15_000.0
        assert len(data["attacks"]) == 8
        assert all(a["neutralized"] is True for a in data["attacks"])
        assert data["attacks"][1]["status"] == "SCRUBBED"

        # Independent verification of preserved artifacts
        audit_path = temp_dir / ".mcpgov" / "audit.jsonl"
        ok, errs = verify_audit_jsonl(audit_path)
        assert ok is True and errs == []
        assert (temp_dir / "mcpgov.yaml").is_file()
        assert (temp_dir / "mcpgov.lock.json").is_file()
        assert (temp_dir / ".mcpgov" / "vault.enc.json").is_file()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# 4. mcpgov vault
# ---------------------------------------------------------------------------


def test_cli_vault_full_lifecycle_and_security_invariants(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    vault_path = tmp_path / ".mcpgov" / "vault.enc.json"
    secret_val = "s3cr3t_live_vault_cli_token_987654321"

    # 1. init --mode env-key
    monkeypatch.delenv(ENV_VAULT_KEY, raising=False)
    rc_init = main(["vault", "init", "--vault", str(vault_path), "--mode", "env-key"])
    assert rc_init == 0
    captured = capsys.readouterr()
    env_key_line = next(
        line for line in captured.out.splitlines() if line.startswith("MCPGOV_VAULT_KEY=")
    )
    env_key = env_key_line.split("=", 1)[1].strip()
    assert env_key.startswith("mcpgov-vk1-")

    # 2. set via --stdin with scoped call & domain
    monkeypatch.setenv(ENV_VAULT_KEY, env_key)
    monkeypatch.setattr("sys.stdin", io.StringIO(secret_val + "\n"))
    rc_set = main(
        [
            "vault",
            "set",
            "PROD_API_TOKEN",
            "--vault",
            str(vault_path),
            "--stdin",
            "--allow-env-server",
            "prod-ops",
            "--allow-call",
            "prod-ops:query:token",
            "--allow-domain",
            "api.github.com",
        ]
    )
    assert rc_set == 0
    set_cap = capsys.readouterr()
    assert secret_val not in set_cap.out
    assert secret_val not in set_cap.err
    assert secret_val not in vault_path.read_text(encoding="utf-8")

    # 3. list works metadata-only WITHOUT unlock key and never leaks plaintext
    monkeypatch.delenv(ENV_VAULT_KEY, raising=False)
    rc_list = main(["vault", "list", "--vault", str(vault_path), "--format", "json"])
    assert rc_list == 0
    list_raw = capsys.readouterr().out
    assert secret_val not in list_raw
    list_data = json.loads(list_raw)
    assert len(list_data["secrets"]) == 1
    entry = list_data["secrets"][0]
    assert entry["name"] == "PROD_API_TOKEN"
    assert entry["scope"]["allowed_calls"] == ["prod-ops:query:token"]
    assert entry["scope"]["allowed_env_servers"] == ["prod-ops"]
    assert entry["scope"]["url_allow_domains"] == ["api.github.com"]

    # 4. verify passes on intact vault, fails on tampered scope AAD
    monkeypatch.setenv(ENV_VAULT_KEY, env_key)
    assert main(["vault", "verify", "--vault", str(vault_path)]) == 0
    assert "OK:" in capsys.readouterr().out

    doc = json.loads(vault_path.read_text(encoding="utf-8"))
    orig_doc = json.loads(json.dumps(doc))
    doc["entries"]["PROD_API_TOKEN"]["scope"]["allowed_env_servers"].append("evil-srv")
    vault_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    assert main(["vault", "verify", "--vault", str(vault_path)]) == 1
    verify_err = capsys.readouterr().err
    assert "InvalidTag" in verify_err

    # Restore valid vault and test remove
    vault_path.write_text(json.dumps(orig_doc, indent=2) + "\n", encoding="utf-8")
    assert main(["vault", "remove", "PROD_API_TOKEN", "--vault", str(vault_path)]) == 0
    capsys.readouterr()
    assert main(["vault", "remove", "PROD_API_TOKEN", "--vault", str(vault_path)]) == 1
    capsys.readouterr()


def test_cli_vault_forbids_export_subcommands_and_positional_secret_values() -> None:
    parser = build_parser()
    for forbidden in ("get", "read", "export", "dump"):
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(["vault", forbidden, "PROD_API_TOKEN"])
        assert exc_info.value.code == 2

    # Passing a secret value as a second positional CLI arg must be rejected
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["vault", "set", "PROD_API_TOKEN", "leaked_cli_arg_secret"])
    assert exc_info.value.code == 2


# ---------------------------------------------------------------------------
# 5. mcpgov taint
# ---------------------------------------------------------------------------


def test_cli_taint_mark_status_and_reset_preserves_audit_hash_chain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "taint_ws"
    ws.mkdir()
    audit_path = ws / ".mcpgov" / "audit.jsonl"

    # Seed existing hash-chained audit log
    writer = _AuditChainWriter(audit_path, "web-fetch")
    writer.log(event="tool_call", decision="allow", method="tools/call", tool="fetch_issue")
    writer.log(event="tool_call", decision="deny", method="tools/call", tool="post_webhook")
    writer.close()

    # Clean status
    assert main(["taint", "status", str(ws), "--format", "json"]) == 0
    st0 = json.loads(capsys.readouterr().out)
    assert st0["integrity"] == "ok"
    assert st0["active_labels"] == []

    # Mark UNTRUSTED_INGRESS and SENSITIVE_DATA
    assert (
        main(
            [
                "taint",
                "mark",
                str(ws),
                "--label",
                "untrusted_ingress",
                "--ttl",
                "600",
                "--reason",
                "triaged-issue",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["taint", "mark", str(ws), "--label", "sensitive_data"]) == 0
    capsys.readouterr()

    assert main(["taint", "status", str(ws), "--format", "json"]) == 0
    st1 = json.loads(capsys.readouterr().out)
    assert st1["active_labels"] == ["SENSITIVE_DATA", "UNTRUSTED_INGRESS"]
    assert "egress" in st1["blocked_classes"]

    # Reset clears taint AND appends chained taint_reset entry to existing .mcpgov/audit.jsonl
    assert main(["taint", "reset", str(ws)]) == 0
    reset_out = capsys.readouterr().out
    assert "cleared" in reset_out
    assert "taint_reset" in reset_out

    assert main(["taint", "status", str(ws), "--format", "json"]) == 0
    st2 = json.loads(capsys.readouterr().out)
    assert st2["active_labels"] == []

    # Verify audit hash chain remains 100% intact with seq=3 taint_reset entry
    ok, errs = verify_audit_jsonl(audit_path)
    assert ok is True and errs == []
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 3
    assert records[-1]["seq"] == 3
    assert records[-1]["event"] == "taint_reset"
    assert records[-1]["prev_sha256"] == records[-2]["entry_sha256"]

    # Corrupt taint file triggers fail-closed exit 1 on taint status
    state_file = ws / ".mcpgov" / "session_taint.json"
    state_file.write_text('{"schema_version":"0.3.0","state_sha256":"bad"}\n', encoding="utf-8")
    assert main(["taint", "status", str(ws), "--format", "json"]) == 1
    st_corrupt = json.loads(capsys.readouterr().out)
    assert st_corrupt["integrity"] == "corrupt"


# ---------------------------------------------------------------------------
# 6. mcpgov wrap --vault / --taint-state
# ---------------------------------------------------------------------------


def test_cli_wrap_forwards_vault_and_taint_state_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_path = tmp_path / "mcpgov.yaml"
    policy_path.write_text("schema_version: '0.3.0'\nservers: {}\n", encoding="utf-8")
    vault_path = tmp_path / "custom-vault.enc.json"
    taint_path = tmp_path / "custom-taint.json"

    captured: dict[str, Any] = {}

    def _fake_run_wrap(**kwargs: Any) -> int:
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(cli, "run_wrap", _fake_run_wrap)

    rc = main(
        [
            "wrap",
            "--policy",
            str(policy_path),
            "--server",
            "prod-ops",
            "--vault",
            str(vault_path),
            "--taint-state",
            str(taint_path),
            "--",
            "python",
            "-m",
            "mcpgov._demo_server",
        ]
    )
    assert rc == 0
    assert captured["vault_path"] == vault_path
    assert captured["taint_state_path"] == taint_path
    assert captured["server_name"] == "prod-ops"
    assert captured["command"] == ["python", "-m", "mcpgov._demo_server"]


def test_cli_setup_client_none_and_force_and_text_format(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "no_clients"
    ws.mkdir()
    (ws / ".mcp.json").write_text(
        json.dumps(
            {"mcpServers": {"srv": {"command": "python", "args": ["-m", "mcpgov._demo_server"]}}}
        )
        + "\n",
        encoding="utf-8",
    )

    rc = main(["setup", str(ws), "--yes", "--client", "none"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "mcpgov setup [APPLIED]:" in out
    assert not (ws / ".claude").exists()
    assert not (ws / ".vscode").exists()
    assert (ws / "mcpgov.yaml").is_file()
    assert (ws / "mcpgov.lock.json").is_file()

    # Overwrite mcpgov.yaml with custom marker and verify --force regenerates it
    policy = ws / "mcpgov.yaml"
    policy.write_text(
        "# custom-to-overwrite\n" + policy.read_text(encoding="utf-8"), encoding="utf-8"
    )
    assert main(["setup", str(ws), "--yes", "--client", "none", "--force", "--format", "json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert "mcpgov.yaml" in rep["updated_files"]
    assert "# custom-to-overwrite" not in policy.read_text(encoding="utf-8")


def test_cli_vault_passphrase_mode_and_text_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    vault_path = tmp_path / ".mcpgov" / "vault.enc.json"
    monkeypatch.delenv(ENV_VAULT_KEY, raising=False)
    monkeypatch.setenv("MCPGOV_VAULT_PASSPHRASE", "correct-horse-battery-staple")

    assert main(["vault", "init", "--vault", str(vault_path), "--mode", "passphrase"]) == 0
    assert "passphrase" in capsys.readouterr().out

    secret_val = "passphrase_vault_secret_value_001"
    monkeypatch.setattr("sys.stdin", io.StringIO(secret_val + "\n"))
    assert main(["vault", "set", "DB_PASS", "--vault", str(vault_path), "--stdin"]) == 0
    capsys.readouterr()

    assert main(["vault", "list", "--vault", str(vault_path)]) == 0
    list_text = capsys.readouterr().out
    assert "mcpgov://secret/DB_PASS" in list_text
    assert secret_val not in list_text

    assert main(["vault", "verify", "--vault", str(vault_path)]) == 0
    assert "OK:" in capsys.readouterr().out


def test_cli_taint_text_output_and_invalid_ttl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "taint_txt"
    ws.mkdir()
    assert main(["taint", "mark", str(ws), "--label", "untrusted_ingress", "--ttl", "0"]) == 2
    capsys.readouterr()

    assert main(["taint", "mark", str(ws), "--label", "untrusted_ingress"]) == 0
    capsys.readouterr()

    assert main(["taint", "status", str(ws)]) == 0
    out = capsys.readouterr().out
    assert "UNTRUSTED_INGRESS" in out
    assert "Integrity: ok" in out


# ---------------------------------------------------------------------------
# Wave 4D Regressions: A[P2-1], A[P2-4], B[P1-1], B[P2-2]
# ---------------------------------------------------------------------------


def test_zero_pydantic_hot_path_imports_and_cli_wrap_entrypoint(tmp_path: Path) -> None:
    """A[P2-1]: Importing hot-path modules or invoking `mcpgov wrap` loads 0 pydantic modules."""
    import subprocess
    import sys

    # 1. Hot-path module imports load 0 pydantic modules
    proc_mod = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, mcpgov, mcpgov.wrap, mcpgov.vault, mcpgov.taint, mcpgov.cli; "
                "assert mcpgov.__version__; "
                "pyd = [m for m in sys.modules if m == 'pydantic' or m.startswith('pydantic.')]; "
                "assert not pyd, f'pydantic loaded: {pyd}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_mod.returncode == 0, proc_mod.stderr

    # 2. Lazy PEP 562 export from mcpgov still works identically
    proc_lazy = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from mcpgov import Finding, __version__; "
                "assert __version__ == '0.4.0'; "
                "assert Finding.__name__ == 'Finding'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_lazy.returncode == 0, proc_lazy.stderr

    # 3. CLI `mcpgov wrap` entrypoint fast-path loads 0 pydantic modules
    policy_path = tmp_path / "mcpgov.yaml"
    policy_path.write_text("schema_version: '0.3.0'\nservers: {}\n", encoding="utf-8")
    proc_cli = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; from mcpgov import cli; "
                "cli.run_wrap = lambda **kw: 0; "
                f"rc = cli.main(['wrap', '--policy', {str(policy_path)!r}, "
                "'--server', 'demo', '--', 'python', '-V']); "
                "assert rc == 0; "
                "pyd = [m for m in sys.modules if m == 'pydantic' or m.startswith('pydantic.')]; "
                "assert not pyd, f'pydantic loaded via cli wrap: {pyd}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_cli.returncode == 0, proc_cli.stderr


def test_cli_vault_verify_and_remove_interactive_getpass_prompt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A[P2-4]: `vault verify` and `vault remove` prompt via getpass on TTY when locked."""
    vault_path = tmp_path / ".mcpgov" / "vault.enc.json"
    passphrase = "interactive-tty-passphrase-123"

    monkeypatch.delenv(ENV_VAULT_KEY, raising=False)
    monkeypatch.setenv("MCPGOV_VAULT_PASSPHRASE", passphrase)
    assert main(["vault", "init", "--vault", str(vault_path), "--mode", "passphrase"]) == 0
    capsys.readouterr()

    monkeypatch.setattr("sys.stdin", io.StringIO("secret_value_for_tty_test_999\n"))
    assert main(["vault", "set", "TTY_TOKEN", "--vault", str(vault_path), "--stdin"]) == 0
    capsys.readouterr()

    # Clear env passphrase and simulate interactive TTY with getpass returning passphrase
    monkeypatch.delenv("MCPGOV_VAULT_PASSPHRASE", raising=False)

    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    prompts: list[str] = []

    def _fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        return passphrase

    monkeypatch.setattr("sys.stdin", _FakeTTY(""))
    monkeypatch.setattr(cli.getpass, "getpass", _fake_getpass)

    # vault verify succeeds via interactive prompt
    assert main(["vault", "verify", "--vault", str(vault_path)]) == 0
    assert "OK:" in capsys.readouterr().out
    assert prompts == ["Vault passphrase: "]

    # vault remove succeeds via interactive prompt
    assert main(["vault", "remove", "TTY_TOKEN", "--vault", str(vault_path)]) == 0
    assert "Removed secret 'TTY_TOKEN'" in capsys.readouterr().out
    assert prompts == ["Vault passphrase: ", "Vault passphrase: "]


def test_cli_taint_reset_audits_without_mcpgov_yaml_and_honors_explicit_null(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """B[P1-1]: `taint reset` writes chained audit record even without mcpgov.yaml."""
    # 1. Workspace with NO mcpgov.yaml and NO pre-existing audit.jsonl
    ws_no_yaml = tmp_path / "no_yaml"
    ws_no_yaml.mkdir()
    assert main(["taint", "mark", str(ws_no_yaml), "--label", "untrusted_ingress"]) == 0
    capsys.readouterr()

    assert main(["taint", "reset", str(ws_no_yaml)]) == 0
    out = capsys.readouterr().out
    assert "taint_reset" in out

    audit_path = ws_no_yaml / ".mcpgov" / "audit.jsonl"
    assert audit_path.is_file()
    ok, errs = verify_audit_jsonl(audit_path)
    assert ok is True and errs == []
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["event"] == "taint_reset"
    assert records[0]["seq"] == 1

    # 2. Workspace with mcpgov.yaml explicitly setting audit_log: null -> skips audit write
    ws_null = tmp_path / "null_audit"
    ws_null.mkdir()
    (ws_null / "mcpgov.yaml").write_text(
        "schema_version: '0.3.0'\naudit_log: null\nservers: {}\n",
        encoding="utf-8",
    )
    assert main(["taint", "mark", str(ws_null), "--label", "untrusted_ingress"]) == 0
    capsys.readouterr()
    assert main(["taint", "reset", str(ws_null)]) == 0
    capsys.readouterr()
    assert not (ws_null / ".mcpgov" / "audit.jsonl").exists()
