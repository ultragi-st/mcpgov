"""Usability tests for setup and doctor: the README flow must yield working servers."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from mcpgov import __version__
from mcpgov.analyze import analyze_bundle
from mcpgov.doctor import run_doctor
from mcpgov.ingest import collect_extended_inputs
from mcpgov.models import Severity
from mcpgov.policy import (
    BALANCED_DENY_TOOLS,
    PolicyConfig,
    ServerPolicy,
    _is_already_wrapped,
    harden_workspace,
    init_policy,
    mcpgov_launcher,
    mcpgov_on_user_path,
)
from mcpgov.ux import format_setup_text, run_setup
from mcpgov.wrap import evaluate_tool_access


def _make_realistic_workspace(ws: Path) -> Path:
    """Mirror the audit's sample: a small app plus Claude and two stdio MCP servers."""
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / ".claude").mkdir(exist_ok=True)
    (ws / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    (ws / "package.json").write_text('{"name": "demo", "version": "1.0.0"}\n', encoding="utf-8")
    (ws / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": []}}), encoding="utf-8"
    )
    (ws / "devserver.py").write_text("import sys\nfor _ in sys.stdin:\n    pass\n")
    (ws / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "filesystem": {"command": "python", "args": ["devserver.py"]},
                    "fetch": {"command": "python", "args": ["devserver.py"]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return ws


def _no_mcpgov_on_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("mcpgov.policy.shutil.which", lambda *_a, **_k: None)


def _mcp_servers(ws: Path) -> dict[str, Any]:
    servers = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert isinstance(servers, dict)
    return servers


# --- servers must start even when `mcpgov` is not on PATH -------------------------------


def test_python_dash_m_mcpgov_version() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "mcpgov", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert __version__ in proc.stdout


def test_setup_falls_back_to_sys_executable_and_stays_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_mcpgov_on_path(monkeypatch)
    ws = _make_realistic_workspace(tmp_path / "ws")

    report = run_setup(ws, yes=True, clients="claude")
    servers = _mcp_servers(ws)
    expected_cmd = os.path.abspath(sys.executable)
    for name in ("filesystem", "fetch"):
        entry = servers[name]
        assert entry["command"] == expected_cmd
        assert entry["args"][:3] == ["-m", "mcpgov", "wrap"]
        assert entry["args"][-3:] == ["--", "python", "devserver.py"]
        assert _is_already_wrapped(entry["command"], entry["args"])
    assert any("not on your PATH" in w and "uv tool install" in w for w in report.warnings)
    assert report.launcher == (expected_cmd, "-m", "mcpgov")

    mcp_text = (ws / ".mcp.json").read_text(encoding="utf-8")
    second = run_setup(ws, yes=True, clients="claude")
    assert (ws / ".mcp.json").read_text(encoding="utf-8") == mcp_text
    assert ".mcp.json" in second.preserved_files
    assert not any("not on your PATH" in w for w in second.warnings)


def test_setup_repairs_previous_bare_mcpgov_entries_when_not_on_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_mcpgov_on_path(monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    wrapped_args = ["wrap", "--policy", "mcpgov.yaml", "--server", "fs", "--", "python", "s.py"]
    (ws / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fs": {"command": "mcpgov", "args": wrapped_args}}}),
        encoding="utf-8",
    )
    harden_workspace(ws, clients=(), wrap_stdio=True, write=True)
    entry = _mcp_servers(ws)["fs"]
    assert entry["command"] == os.path.abspath(sys.executable)
    assert entry["args"] == ["-m", "mcpgov", *wrapped_args]


def test_bare_mcpgov_kept_when_installed_on_user_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mcpgov.policy.mcpgov_on_user_path", lambda: True)
    ws = _make_realistic_workspace(tmp_path / "ws")
    report = run_setup(ws, yes=True, clients="claude")
    entry = _mcp_servers(ws)["filesystem"]
    assert entry["command"] == "mcpgov"
    assert entry["args"][:1] == ["wrap"]
    assert not any("not on your PATH" in w for w in report.warnings)


def test_mcpgov_only_in_active_venv_is_not_on_user_path(monkeypatch: pytest.MonkeyPatch) -> None:
    scripts_dir = str(Path(sys.executable).parent)
    if sys.prefix == sys.base_prefix or shutil.which("mcpgov", path=scripts_dir) is None:
        pytest.skip("requires running inside a virtualenv with the mcpgov script installed")
    monkeypatch.setenv("PATH", scripts_dir)
    assert mcpgov_on_user_path() is False
    monkeypatch.setenv("PATH", os.pathsep.join([scripts_dir, str(Path(scripts_dir).parent)]))
    assert mcpgov_on_user_path() is False


def test_mcpgov_launcher_preserves_posix_venv_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSIX virtualenvs symlink .venv/bin/python -> base python; do not dereference it."""
    _no_mcpgov_on_path(monkeypatch)
    base_py = tmp_path / "base" / "python3"
    base_py.parent.mkdir(parents=True)
    base_py.write_text("#!/bin/sh\n", encoding="utf-8")
    venv_py = tmp_path / ".venv" / "bin" / "python"
    venv_py.parent.mkdir(parents=True)
    try:
        venv_py.symlink_to(base_py)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable on this OS/user: {exc}")

    monkeypatch.setattr("mcpgov.policy.sys.executable", str(venv_py))
    launcher = mcpgov_launcher()
    assert launcher == [os.path.abspath(str(venv_py)), "-m", "mcpgov"]
    assert Path(launcher[0]).resolve() == base_py.resolve()
    assert launcher[0] != str(base_py.resolve())


# --- posture defaults and guidance ------------------------------------------------------


def test_init_policy_path_jailed_fs_servers_allow_writes(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "filesystem": {"command": "python", "args": ["fs.py"]},
                    "fetch": {"command": "python", "args": ["f.py"]},
                    "postgres": {"command": "python", "args": ["pg.py"]},
                    "linear": {"command": "python", "args": ["l.py"]},
                }
            }
        ),
        encoding="utf-8",
    )
    text = init_policy(tmp_path)
    loaded = yaml.safe_load(text)
    PolicyConfig.model_validate(loaded)
    servers = loaded["servers"]
    assert servers["filesystem"]["read_only"] is False
    assert servers["filesystem"]["arg_rules"]["*"]["path_jail"]["allowed_roots"] == ["."]
    assert servers["filesystem"]["deny_tools"] == []
    # Databases stay read-only; the rest may act without running commands or deleting.
    assert servers["postgres"]["read_only"] is True
    for name in ("fetch", "linear"):
        assert servers[name]["read_only"] is False
        assert servers[name]["deny_tools"] == list(BALANCED_DENY_TOOLS)

    assert "# filesystem: writes allowed inside workspace" in text
    assert (
        "# fetch: egress to any public domain "
        "(servers.fetch.arg_rules['*'].url_allow_domains.allow_any_public_domain)"
    ) in text
    assert "safe_egress_domains" in text and "#   - docs.python.org" in text
    assert "mcpgov taint reset" in text
    # Unset per-server override = inherit defaults.block_outbound_secrets; not emitted.
    assert all("block_outbound_secrets" not in cfg for cfg in servers.values())


@pytest.mark.parametrize(
    ("tool", "allowed"),
    [
        *((t, True) for t in ("Click", "Type", "create_issue", "send_message", "get_skill")),
        *((t, True) for t in ("browser_navigate", "retrieval_search", "process_image")),
        *((t, False) for t in ("PowerShell", "run_command", "execute_code", "runScript")),
        *((t, False) for t in ("GMAIL_DELETE_MESSAGE", "drop_table", "kill_process")),
        *((t, False) for t in ("Registry", "Process", "FileSystem", "browser_evaluate")),
    ],
)
def test_balanced_default_is_usable_and_refuses_dangerous_tools(tool: str, allowed: bool) -> None:
    assert evaluate_tool_access(tool, [], BALANCED_DENY_TOOLS)[0] is allowed


def test_balanced_default_drops_dangerous_tools_from_known_list(tmp_path: Path) -> None:
    spec = {"name": "crm", "command": "python", "tools": ["get_user", "delete_user"]}
    crm = yaml.safe_load(init_policy(tmp_path, [spec]))["servers"]["crm"]
    assert crm["allow_tools"] == ["get_user"]
    assert not evaluate_tool_access("delete_user", crm["allow_tools"], crm["deny_tools"])[0]


def test_init_policy_only_file_servers_skip_the_deny_list(tmp_path: Path) -> None:
    """A path jail does not constrain drop_table or exec, so only real file servers skip it."""
    specs = [
        {
            "name": "mock",
            "command": "python",
            "args": ["mock_server.py"],
            "capabilities": ["fs_read"],
        },
        {"name": "docs", "command": "python", "args": ["C:/Users/x/profile/s.py"]},
        {"name": "fs", "command": "npx", "args": ["-y", "@scope/server-filesystem", "."]},
        {"name": "srv", "command": "python", "args": ["s.py"], "capabilities": ["fs_write"]},
        {
            "name": "repo-tools",
            "command": "python",
            "args": ["s.py"],
            "capabilities": ["exec_shell"],
        },
    ]
    servers = yaml.safe_load(init_policy(tmp_path, specs))["servers"]
    assert not any(cfg["read_only"] for cfg in servers.values())
    assert {n for n, cfg in servers.items() if not cfg["deny_tools"]} == {"fs", "srv"}


def test_setup_text_lists_posture_and_every_added_client_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_mcpgov_on_path(monkeypatch)
    ws = _make_realistic_workspace(tmp_path / "ws")
    report = run_setup(ws, yes=True, clients="claude")
    out = format_setup_text(report)

    assert "filesystem: writes allowed inside workspace" in out
    assert "(servers.filesystem.read_only)" in out
    assert (
        "fetch: egress to any public domain "
        "(servers.fetch.arg_rules['*'].url_allow_domains.allow_any_public_domain)"
    ) in out
    assert "mcpgov taint reset" in out and "safe_egress_domains" in out

    deny = json.loads((ws / ".claude" / "settings.json").read_text(encoding="utf-8"))[
        "permissions"
    ]["deny"]
    added = dict(report.client_rules_added)["claude permissions.deny"]
    assert set(added) == set(deny)
    for rule in deny:
        assert rule in out, f"deny rule {rule!r} added silently"
    assert "Bash(curl *)" in out and "Edit(.claude/**)" in out

    # Second run adds nothing, so no rules are listed again.
    assert run_setup(ws, yes=True, clients="claude").client_rules_added == ()


def test_server_policy_accepts_per_server_block_outbound_secrets() -> None:
    assert ServerPolicy().block_outbound_secrets is None
    assert ServerPolicy.model_validate(
        {"block_outbound_secrets": False}
    ).block_outbound_secrets is (False)
    cfg = PolicyConfig.model_validate({"servers": {"fs": {"block_outbound_secrets": True}}})
    assert cfg.servers["fs"].block_outbound_secrets is True


# --- committed .env templates stay editable ---------------------------------------------


def test_client_deny_rules_allow_dotenv_templates(tmp_path: Path) -> None:
    harden_workspace(tmp_path, clients=("claude", "opencode", "vscode"), write=True)
    deny = json.loads((tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8"))[
        "permissions"
    ]["deny"]
    for secret in (".env", ".env.local", ".env.*.local", ".env.production", ".env.dev"):
        assert f"Read({secret})" in deny and f"Edit({secret})" in deny
    for template in (".env.example", ".env.sample", ".env.template", ".env.dist"):
        assert f"Read({template})" not in deny and f"Edit({template})" not in deny
    assert "Read(.env.*)" not in deny and "Edit(.env.*)" not in deny

    oc = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))["permission"]
    assert oc["edit"][".env.local"] == "deny" and ".env.*" not in oc["edit"]
    vsc = json.loads((tmp_path / ".vscode" / "settings.json").read_text(encoding="utf-8"))
    edits = vsc["chat.tools.edits.autoApprove"]
    assert edits["**/.env.local"] is False and "**/.env.*" not in edits


# --- doctor credits installed controls and does not loop --------------------------------


def test_doctor_score_improves_after_setup_without_setup_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_mcpgov_on_path(monkeypatch)
    ws = _make_realistic_workspace(tmp_path / "ws")
    before = run_doctor(ws)
    assert before.score is not None
    assert any("mcpgov setup" in rec for rec in before.recommendations)

    run_setup(ws, yes=True, clients="claude")
    after = run_doctor(ws)
    assert after.score is not None
    assert after.wrapped_servers == after.total_stdio_servers == 2
    assert after.policy_status == "ok" and after.lockfile_status == "ok"
    assert after.score >= before.score + 25
    assert after.grade in {"A", "B"}

    rule_ids = {issue.rule_id for issues in after.issues_by_bucket.values() for issue in issues}
    # Controls setup installed (path jail, hash-chained audit) are credited.
    assert "MCP-AST-002" not in rule_ids
    assert "MCP-PERM-002" not in rule_ids
    # What remains is not fixable by setup: a dependency lockfile and the deliberate
    # write-without-approval trade-off for the jailed filesystem server.
    assert rule_ids <= {"MCP-SC-002", "MCP-PERM-001"}
    assert not any("mcpgov setup" in rec for rec in after.recommendations)
    assert any("MCP-PERM-001" in rec for rec in after.recommendations)

    again = run_setup(ws, yes=True, clients="claude")
    assert again.after_score == after.score
    assert not again.created_files and not again.updated_files


def test_unwrapped_servers_findings_not_suppressed_by_policy(tmp_path: Path) -> None:
    ws = _make_realistic_workspace(tmp_path / "ws")
    (ws / "mcpgov.yaml").write_text(init_policy(ws), encoding="utf-8")
    ingest = collect_extended_inputs(ws)
    bundle = analyze_bundle(
        target_path=str(ws),
        artifacts=ingest.artifacts,
        servers=ingest.servers,
        target_root=ws,
    )
    rule_ids = {f.rule_id for f in bundle.findings}
    assert "MCP-AST-002" in rule_ids
    assert "MCP-PERM-002" in rule_ids


def test_wrapped_server_with_invalid_policy_earns_no_credit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_mcpgov_on_path(monkeypatch)
    ws = _make_realistic_workspace(tmp_path / "ws")
    run_setup(ws, yes=True, clients="claude")
    (ws / "mcpgov.yaml").write_text("servers:\n  filesystem:\n    bogus_key: 1\n", "utf-8")
    ingest = collect_extended_inputs(ws)
    bundle = analyze_bundle(
        target_path=str(ws),
        artifacts=ingest.artifacts,
        servers=ingest.servers,
        target_root=ws,
    )
    ast002 = [f for f in bundle.findings if f.rule_id == "MCP-AST-002"]
    assert ast002 and ast002[0].severity is Severity.HIGH


# --- MCP-SC-002 names the dependency lockfile it expects --------------------------------


def test_sc002_names_expected_dependency_lockfiles(tmp_path: Path) -> None:
    ws = _make_realistic_workspace(tmp_path / "ws")
    ingest = collect_extended_inputs(ws)
    bundle = analyze_bundle(target_path=str(ws), artifacts=ingest.artifacts, servers=ingest.servers)
    sc002 = [f for f in bundle.findings if f.rule_id == "MCP-SC-002"]
    assert sc002
    text = sc002[0].title + " " + sc002[0].description
    for name in ("uv.lock", "poetry.lock", "package-lock.json", "pnpm-lock.yaml"):
        assert name in text
    assert "requirements.txt" in text and "hash" in text
    assert "mcpgov.lock.json" in sc002[0].description
