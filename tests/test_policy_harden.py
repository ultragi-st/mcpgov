"""Tests for `mcpgov.policy`: init-policy, harden, tighten, and audit log verification."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from mcpgov.models import Capability, McpServerSpec, TransportKind
from mcpgov.policy import (
    PolicyConfig,
    harden_workspace,
    init_policy,
    load_policy,
    load_policy_dict,
    tighten_policy,
    verify_audit_jsonl,
)
from mcpgov.wrap import _AuditChainWriter


def test_init_policy_fingerprints_stack_and_never_embeds_secrets(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "postgres": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-postgres"],
                        "env": {
                            "PGHOST": "localhost",
                            "DATABASE_PASSWORD": "SUPER_SECRET_VALUE_999",
                        },
                    },
                    "fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "."],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    yaml_text = init_policy(tmp_path)
    assert "python, node" in yaml_text
    assert "SUPER_SECRET_VALUE_999" not in yaml_text
    assert "DATABASE_PASSWORD" in yaml_text  # mentioned in comment only, not in allow_env

    parsed = yaml.safe_load(yaml_text)
    cfg = PolicyConfig.model_validate(parsed)
    assert cfg.schema_version == "0.3.0"
    assert "postgres" in cfg.servers
    assert "fs" in cfg.servers
    assert cfg.servers["postgres"].read_only is True
    assert "DATABASE_PASSWORD" not in cfg.servers["postgres"].allow_env
    assert "PGHOST" in cfg.servers["postgres"].allow_env
    assert "sql_read_only" in cfg.servers["postgres"].arg_rules["*"]
    assert "path_jail" in cfg.servers["fs"].arg_rules["*"]


def test_init_policy_accepts_mcp_server_specs(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text('[package]\nname="app"\n', encoding="utf-8")
    (tmp_path / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    specs = [
        McpServerSpec(
            name="git-tools",
            transport=TransportKind.STDIO,
            command="uvx",
            args=("mcp-server-git",),
            env_keys=frozenset({"GIT_AUTHOR_NAME", "GITHUB_TOKEN"}),
            capabilities=frozenset({Capability.EXEC_SHELL}),
            loc=".mcp.json",
            tools=("git_status", "git_log"),
        ),
        McpServerSpec(
            name="web-fetch",
            transport=TransportKind.STDIO,
            command="uvx",
            args=("mcp-server-fetch",),
            capabilities=frozenset({Capability.NET_EGRESS}),
            loc=".mcp.json",
        ),
    ]
    yaml_text = init_policy(tmp_path, server_specs=specs)
    assert "rust, go" in yaml_text
    policy_file = tmp_path / "mcpgov.yaml"
    policy_file.write_text(yaml_text, encoding="utf-8")

    cfg = load_policy(policy_file)
    raw = load_policy_dict(policy_file)
    assert cfg.servers["git-tools"].allow_tools == ["git_status", "git_log"]
    assert "GITHUB_TOKEN" not in cfg.servers["git-tools"].allow_env
    assert "GIT_AUTHOR_NAME" in cfg.servers["git-tools"].allow_env
    assert "no_shell_meta" in raw["servers"]["git-tools"]["arg_rules"]["*"]
    assert "url_allow_domains" in raw["servers"]["web-fetch"]["arg_rules"]["*"]


def test_harden_workspace_dry_run_then_write_all_clients(tmp_path: Path) -> None:
    # Seed intentionally insecure client configs
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "bypassPermissions",
                    "allow": ["Bash(*)", "Read(src/**)"],
                    "deny": ["Read(custom.secret)"],
                },
                "enableAllProjectMcpServers": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps({"permission": {"bash": "allow", "edit": {"*": "allow"}}}),
        encoding="utf-8",
    )
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'approval_policy = "untrusted"\nsandbox_mode = "danger-full-access"\n',
        encoding="utf-8",
    )
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "settings.json").write_text(
        json.dumps({"chat.tools.global.autoApprove": True, "editor.tabSize": 4}),
        encoding="utf-8",
    )

    # Dry-run: produces diffs, modifies ZERO files on disk
    before_claude = (tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8")
    dry_changes = harden_workspace(tmp_path, write=False)
    assert len(dry_changes) == 4
    assert all(c.changed and not c.applied and "--- a/" in c.diff for c in dry_changes)
    assert (tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8") == before_claude

    # Apply atomically
    applied_changes = harden_workspace(tmp_path, write=True)
    assert all(c.changed and c.applied for c in applied_changes)

    # Verify Claude settings
    claude_cfg = json.loads((tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert "Bash(*)" not in claude_cfg["permissions"]["allow"]
    assert "Read(src/**)" in claude_cfg["permissions"]["allow"]
    assert "Read(custom.secret)" in claude_cfg["permissions"]["deny"]
    assert "Bash(git -c *)" in claude_cfg["permissions"]["deny"]
    assert "Bash(find * -exec*)" in claude_cfg["permissions"]["deny"]
    assert "Bash(tar * --checkpoint-action*)" in claude_cfg["permissions"]["deny"]
    assert "Edit(.claude/**)" in claude_cfg["permissions"]["deny"]
    assert claude_cfg["permissions"]["defaultMode"] == "default"
    assert claude_cfg["permissions"]["disableBypassPermissionsMode"] == "disable"
    assert "disableBypassPermissionsMode" not in claude_cfg
    assert claude_cfg["enableAllProjectMcpServers"] is False
    assert claude_cfg["sandbox"]["enabled"] is True

    # Verify OpenCode settings
    oc_cfg = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    assert oc_cfg["permission"]["*"] == "ask"
    assert oc_cfg["permission"]["bash"]["*"] == "ask"
    assert oc_cfg["permission"]["bash"]["*mcpgov*taint*reset*"] == "deny"
    assert oc_cfg["permission"]["bash"]["*mcpgov*vault*"] == "deny"
    assert oc_cfg["permission"]["bash"]["*.mcpgov*"] == "deny"
    assert oc_cfg["permission"]["external_directory"] == "deny"
    assert oc_cfg["permission"]["read"][".env"] == "deny"
    assert oc_cfg["permission"]["edit"][".claude/**"] == "deny"

    # Verify Codex v0.149+ valid TOML
    codex_raw = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    codex_cfg = tomllib.loads(codex_raw)
    assert codex_cfg["approval_policy"] == "on-request"
    assert codex_cfg["sandbox_mode"] == "workspace-write"
    assert codex_cfg["sandbox_workspace_write"]["network_access"] is False

    # Verify VS Code settings (and preserved unrelated user settings)
    vscode_cfg = json.loads((tmp_path / ".vscode" / "settings.json").read_text(encoding="utf-8"))
    assert vscode_cfg["editor.tabSize"] == 4
    assert vscode_cfg["chat.tools.global.autoApprove"] is False
    assert vscode_cfg["chat.agent.sandbox.enabled"] is True
    assert vscode_cfg["chat.tools.edits.autoApprove"]["**/.env"] is False
    assert vscode_cfg["chat.tools.edits.autoApprove"]["**/.claude/**"] is False

    # Re-running harden_workspace is idempotent (no changes)
    second_run = harden_workspace(tmp_path, write=False)
    assert all(not c.changed and c.diff == "" for c in second_run)


def test_harden_workspace_wrap_stdio_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Pin the bare `mcpgov` launcher (as when installed via `uv tool install`).
    monkeypatch.setattr("mcpgov.policy.mcpgov_on_user_path", lambda: True)
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "db": {"command": "uvx", "args": ["mcp-postgres", "postgres://db"]},
                    "remote": {"url": "https://mcp.example.com/sse"},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "already": {
                        "command": "mcpgov",
                        "args": [
                            "wrap",
                            "--policy",
                            "mcpgov.yaml",
                            "--server",
                            "already",
                            "--",
                            "npx",
                            "srv",
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "mcp.json").write_text(
        json.dumps({"servers": {"files": {"command": "node", "args": ["server.js"]}}}),
        encoding="utf-8",
    )

    changes = harden_workspace(
        tmp_path, clients=(), policy_path="mcpgov.yaml", wrap_stdio=True, write=True
    )
    by_rel = {c.path.relative_to(tmp_path).as_posix(): c for c in changes}
    assert by_rel[".mcp.json"].changed and by_rel[".mcp.json"].applied
    assert not by_rel[".cursor/mcp.json"].changed  # already wrapped
    assert by_rel[".vscode/mcp.json"].changed and by_rel[".vscode/mcp.json"].applied

    mcp_data = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert mcp_data["mcpServers"]["db"] == {
        "command": "mcpgov",
        "args": [
            "wrap",
            "--policy",
            "mcpgov.yaml",
            "--server",
            "db",
            "--",
            "uvx",
            "mcp-postgres",
            "postgres://db",
        ],
    }
    assert mcp_data["mcpServers"]["remote"] == {"url": "https://mcp.example.com/sse"}

    vsc_data = json.loads((tmp_path / ".vscode" / "mcp.json").read_text(encoding="utf-8"))
    assert vsc_data["servers"]["files"]["command"] == "mcpgov"
    assert vsc_data["servers"]["files"]["args"][-2:] == ["node", "server.js"]

    # Second pass must be 100% idempotent
    second = harden_workspace(
        tmp_path, clients=(), policy_path="mcpgov.yaml", wrap_stdio=True, write=True
    )
    assert all(not c.changed for c in second)


def test_tighten_policy_shrinks_allow_tools_and_locks_unused(tmp_path: Path) -> None:
    policy_path = tmp_path / "mcpgov.yaml"
    policy_data: dict[str, Any] = {
        "schema_version": "0.2.0",
        "workspace_root": ".",
        "lockfile": "mcpgov.lock.json",
        "audit_log": ".mcpgov/audit.jsonl",
        "servers": {
            "db": {
                "read_only": True,
                "allow_tools": ["query", "describe", "export_csv"],
                "deny_tools": [],
            },
            "dormant": {
                "read_only": True,
                "allow_tools": ["never_called"],
                "deny_tools": [],
            },
        },
    }
    policy_path.write_text(yaml.safe_dump(policy_data, sort_keys=False), encoding="utf-8")

    audit_path = tmp_path / ".mcpgov" / "audit.jsonl"
    writer = _AuditChainWriter(audit_path, "db")
    writer.log(event="tool_call", decision="allow", method="tools/call", tool="query", rule="allow")
    writer.log(
        event="tool_call", decision="deny", method="tools/call", tool="export_csv", rule="deny"
    )
    writer.close()

    # Dry-run check
    diff_dry, unused_dry = tighten_policy(policy_path, audit_path, write=False)
    assert unused_dry == {"db": ["describe", "export_csv"], "dormant": ["never_called"]}
    assert "-    - describe" in diff_dry
    assert "export_csv" in policy_path.read_text(encoding="utf-8")

    # Write check
    diff_write, _ = tighten_policy(policy_path, audit_path, write=True)
    assert diff_write == diff_dry
    updated = load_policy(policy_path)
    assert updated.servers["db"].allow_tools == ["query"]
    assert updated.servers["dormant"].allow_tools == []
    assert updated.servers["dormant"].default_allow_tools is False


def test_verify_audit_jsonl_detects_all_tamper_modes(tmp_path: Path) -> None:
    missing_ok, missing_errs = verify_audit_jsonl(tmp_path / "nonexistent.jsonl")
    assert not missing_ok and missing_errs

    log_path = tmp_path / "audit.jsonl"
    writer = _AuditChainWriter(log_path, "srv")
    writer.log(event="tool_call", decision="allow", method="tools/call", tool="query")
    writer.log(
        event="tool_call", decision="deny", method="tools/call", tool="drop_table", severity="HIGH"
    )
    writer.log(event="secret_redacted", decision="redact", method="tools/call", tool="get_secret")
    writer.close()

    ok, errs = verify_audit_jsonl(log_path)
    assert ok and errs == []

    # Corrupt JSON line
    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text(log_path.read_text(encoding="utf-8") + "{not-json\n", encoding="utf-8")
    ok, errs = verify_audit_jsonl(corrupt)
    assert not ok and any("invalid JSON" in e for e in errs)

    # Unsupported client raises ValueError
    with pytest.raises(ValueError, match="Unsupported client"):
        harden_workspace(tmp_path, clients=("unknown-client",))


def test_harden_toml_array_of_tables_datetime_and_vscode_jsonc(tmp_path: Path) -> None:
    # Codex config with [[notify]] array-of-tables and TOML datetime/date/time values
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'approval_policy = "never"\n'
        'sandbox_mode = "danger-full-access"\n'
        "created_at = 2025-06-01T12:34:56Z\n"
        "release_date = 2025-06-01\n"
        "daily_check = 09:30:00\n\n"
        "[[notify]]\n"
        'event = "turn_complete"\n'
        'command = ["echo", "done"]\n\n'
        "[[notify]]\n"
        'event = "error"\n'
        'command = ["echo", "err"]\n',
        encoding="utf-8",
    )

    # VS Code settings.json with JSONC comments and trailing commas
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "settings.json").write_text(
        "{\n"
        "  // User editor preferences\n"
        '  "editor.tabSize": 2,\n'
        "  /* Inline block comment */\n"
        '  "chat.tools.global.autoApprove": true,\n'
        "}\n",
        encoding="utf-8",
    )

    changes = harden_workspace(tmp_path, clients=("codex", "vscode"), write=True)
    assert all(c.changed and c.applied for c in changes)

    codex_raw = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert "[[notify]]" in codex_raw
    codex_parsed = tomllib.loads(codex_raw)
    assert codex_parsed["approval_policy"] == "on-request"
    assert codex_parsed["sandbox_mode"] == "workspace-write"
    assert codex_parsed["sandbox_workspace_write"]["network_access"] is False
    assert len(codex_parsed["notify"]) == 2
    assert codex_parsed["notify"][0]["command"] == ["echo", "done"]
    assert codex_parsed["created_at"].year == 2025
    assert codex_parsed["release_date"].month == 6
    assert codex_parsed["daily_check"].hour == 9

    vscode_parsed = json.loads((tmp_path / ".vscode" / "settings.json").read_text(encoding="utf-8"))
    assert vscode_parsed["editor.tabSize"] == 2
    assert vscode_parsed["chat.tools.global.autoApprove"] is False
    assert vscode_parsed["chat.agent.sandbox.enabled"] is True


def test_harden_claude_placement_and_all_unsafe_modes(tmp_path: Path) -> None:
    from mcpgov.clients import discover_client_profiles

    for unsafe_mode in ("bypassPermissions", "auto", "dontAsk"):
        ws = tmp_path / f"mode_{unsafe_mode}"
        (ws / ".claude").mkdir(parents=True)
        (ws / ".claude" / "settings.json").write_text(
            json.dumps(
                {
                    "disableBypassPermissionsMode": "disable",  # misplaced top-level
                    "permissions": {
                        "defaultMode": unsafe_mode,
                        "allow": ["Bash(*)"],
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        changes = harden_workspace(ws, clients=("claude",), write=True)
        assert len(changes) == 1 and changes[0].changed and changes[0].applied

        cfg = json.loads((ws / ".claude" / "settings.json").read_text(encoding="utf-8"))
        assert "disableBypassPermissionsMode" not in cfg
        assert cfg["permissions"]["disableBypassPermissionsMode"] == "disable"
        assert cfg["permissions"]["defaultMode"] == "default"

        # Cross-check with clients.py parser: must recognize bypass_mode_disabled=True
        profiles = discover_client_profiles(ws)
        claude_profiles = [p for p in profiles if p.client.value == "claude_code"]
        assert claude_profiles and claude_profiles[0].bypass_mode_disabled is True


def test_init_policy_fetch_rule_allows_public_domains_explicitly(tmp_path: Path) -> None:
    specs = [
        McpServerSpec(
            name="fetcher",
            transport=TransportKind.STDIO,
            command="uvx",
            args=("mcp-server-fetch",),
            capabilities=frozenset({Capability.NET_EGRESS}),
            loc=".mcp.json",
        )
    ]
    yaml_text = init_policy(tmp_path, server_specs=specs)
    assert "allow_any_public_domain" in yaml_text
    parsed = yaml.safe_load(yaml_text)
    url_rule = parsed["servers"]["fetcher"]["arg_rules"]["*"]["url_allow_domains"]
    assert url_rule["allowed_domains"] == []
    assert url_rule["allow_any_public_domain"] is True
    assert url_rule["allow_http_localhost"] is False


def test_load_policy_backward_compatible_with_v02_schema(tmp_path: Path) -> None:
    policy_file = tmp_path / "mcpgov.yaml"
    policy_file.write_text(
        "schema_version: '0.2.0'\n"
        "workspace_root: '.'\n"
        "lockfile: 'mcpgov.lock.json'\n"
        "audit_log: '.mcpgov/audit.jsonl'\n"
        "servers:\n"
        "  postgres:\n"
        "    read_only: true\n"
        "    allow_env: ['PGHOST']\n"
        "    allow_tools: ['query']\n",
        encoding="utf-8",
    )
    cfg = load_policy(policy_file)
    assert cfg.schema_version == "0.2.0"
    assert cfg.vault == ".mcpgov/vault.enc.json"
    assert cfg.taint.mode == "enforce"
    assert cfg.servers["postgres"].allow_tools == ["query"]


# ---------------------------------------------------------------------------
# Claude shell denies, OpenCode nested permissions, Codex, and stdio wrapping
# ---------------------------------------------------------------------------


def test_harden_claude_shell_bypass_denies_and_opencode_nested_bash_map(tmp_path: Path) -> None:
    """Expanded Claude shell denies and OpenCode nested permission.bash map."""
    from mcpgov.analyze import analyze_bundle
    from mcpgov.ingest import collect_extended_inputs

    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (tmp_path / "opencode.json").write_text(
        json.dumps(
            {
                "permission": {
                    "bash": {
                        "*": "allow",
                        "pytest": "allow",
                    }
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    changes = harden_workspace(tmp_path, clients=("claude", "opencode"), write=True)
    assert all(c.changed and c.applied for c in changes)

    claude_deny = json.loads((tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8"))[
        "permissions"
    ]["deny"]
    for rule in (
        "Bash(*mcpgov*taint*reset*)",
        "Bash(*mcpgov*vault*)",
        "Bash(rm *.mcpgov*)",
        "Bash(del *.mcpgov*)",
        "Bash(Remove-Item *.mcpgov*)",
    ):
        assert rule in claude_deny

    oc_cfg = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    bash_map = oc_cfg["permission"]["bash"]
    assert bash_map["*"] == "ask"
    assert bash_map["pytest"] == "allow"
    assert bash_map["*mcpgov*taint*reset*"] == "deny"
    assert bash_map["*mcpgov*vault*"] == "deny"
    assert bash_map["*.mcpgov*"] == "deny"
    # Deny rules must come AFTER earlier entries (last-match-wins in OpenCode)
    keys_order = list(bash_map.keys())
    assert keys_order[-3:] == ["*mcpgov*taint*reset*", "*mcpgov*vault*", "*.mcpgov*"]

    # Hardened OpenCode + Claude workspace parses cleanly with 0 findings
    ext = collect_extended_inputs(tmp_path)
    bundle = analyze_bundle(
        str(tmp_path),
        ext.artifacts,
        ext.servers,
        client_profiles=ext.client_profiles,
        target_root=tmp_path,
    )
    assert bundle.findings == ()

    # Re-running harden_workspace is 100% idempotent
    second = harden_workspace(tmp_path, clients=("claude", "opencode"), write=False)
    assert all(not c.changed for c in second)


def test_harden_codex_full_auto_and_modern_permissions_no_legacy_conflict(tmp_path: Path) -> None:
    """Codex full-auto + [permissions.*] hardens cleanly with 0 MCP-AGENT-005."""
    from mcpgov.analyze import analyze_bundle
    from mcpgov.ingest import collect_extended_inputs

    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'approval_policy = "full-auto"\n\n'
        "[permissions.shell]\n"
        'allow = ["pytest"]\n'
        "network = true\n",
        encoding="utf-8",
    )

    changes = harden_workspace(tmp_path, clients=("codex",), write=True)
    assert len(changes) == 1 and changes[0].changed and changes[0].applied

    parsed = tomllib.loads((tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8"))
    assert parsed["approval_policy"] == "on-request"
    assert "sandbox_mode" not in parsed
    assert "sandbox_workspace_write" not in parsed
    assert parsed["permissions"]["shell"]["network"] is False
    assert parsed["permissions"]["shell"]["allow"] == ["pytest"]

    ext = collect_extended_inputs(tmp_path)
    bundle = analyze_bundle(
        str(tmp_path),
        ext.artifacts,
        ext.servers,
        client_profiles=ext.client_profiles,
        target_root=tmp_path,
    )
    assert not any(f.rule_id in {"MCP-AGENT-001", "MCP-AGENT-005"} for f in bundle.findings)

    # Idempotent
    second = harden_workspace(tmp_path, clients=("codex",), write=False)
    assert all(not c.changed for c in second)


def test_wrap_stdio_configs_covers_all_client_config_formats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Wrap stdio servers in mcp.json, .roo, .gemini, opencode.json, and .codex."""
    monkeypatch.setattr("mcpgov.policy.mcpgov_on_user_path", lambda: True)
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"root_srv": {"command": "python", "args": ["a.py"]}}}),
        encoding="utf-8",
    )
    (tmp_path / ".roo").mkdir()
    (tmp_path / ".roo" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"roo_srv": {"command": "node", "args": ["b.js"]}}}),
        encoding="utf-8",
    )
    (tmp_path / ".gemini").mkdir()
    (tmp_path / ".gemini" / "settings.json").write_text(
        json.dumps(
            {
                "approvalMode": "default",
                "mcpServers": {"gem_srv": {"command": "uvx", "args": ["mcp-server-git==0.6.2"]}},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "opencode.json").write_text(
        json.dumps(
            {
                "permission": {"*": "ask"},
                "mcp": {"oc_srv": {"type": "local", "command": ["python", "oc.py"]}},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'approval_policy = "on-request"\n\n'
        "[mcp_servers.codex_srv]\n"
        'command = "python"\n'
        'args = ["codex_srv.py"]\n',
        encoding="utf-8",
    )

    changes = harden_workspace(
        tmp_path, clients=(), policy_path="mcpgov.yaml", wrap_stdio=True, write=True
    )
    changed_rels = {c.path.relative_to(tmp_path).as_posix() for c in changes if c.changed}
    assert changed_rels == {
        "mcp.json",
        ".roo/mcp.json",
        ".gemini/settings.json",
        "opencode.json",
        ".codex/config.toml",
    }

    assert (
        json.loads((tmp_path / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]["root_srv"][
            "command"
        ]
        == "mcpgov"
    )
    assert (
        json.loads((tmp_path / ".roo" / "mcp.json").read_text(encoding="utf-8"))["mcpServers"][
            "roo_srv"
        ]["command"]
        == "mcpgov"
    )
    gem = json.loads((tmp_path / ".gemini" / "settings.json").read_text(encoding="utf-8"))
    assert gem["approvalMode"] == "default"
    assert gem["mcpServers"]["gem_srv"]["command"] == "mcpgov"
    oc = json.loads((tmp_path / "opencode.json").read_text(encoding="utf-8"))
    assert oc["mcp"]["oc_srv"]["command"] == [
        "mcpgov",
        "wrap",
        "--policy",
        "mcpgov.yaml",
        "--server",
        "oc_srv",
        "--",
        "python",
        "oc.py",
    ]
    codex = tomllib.loads((tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8"))
    assert codex["mcp_servers"]["codex_srv"]["command"] == "mcpgov"
    assert codex["mcp_servers"]["codex_srv"]["args"][-2:] == ["python", "codex_srv.py"]

    # Idempotent on second run
    second = harden_workspace(
        tmp_path, clients=(), policy_path="mcpgov.yaml", wrap_stdio=True, write=True
    )
    assert all(not c.changed for c in second)
