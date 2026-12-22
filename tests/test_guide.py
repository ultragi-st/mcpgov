"""Guided menu and plain-language messages."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from mcpgov import cli, guide
from mcpgov.guide import Guide, detect_lang, format_vault_list, recent_blocks
from mcpgov.vault import list_secrets

SECRET = "made-up-value-123456"


def _answers(*values: str) -> Callable[[str], str]:
    queue = iter(values)

    def ask(_prompt: str) -> str:
        try:
            return next(queue)
        except StopIteration:
            raise EOFError from None

    return ask


def _guide(base: Path, *values: str, lang: str = "en", secret: str = SECRET) -> Guide:
    return Guide(base, lang, _answers(*values), lambda _p: secret, key_dir=base / "keys")


@pytest.fixture(autouse=True)
def _no_user_configs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guide, "_user_configs", list)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    config = {"mcpServers": {"crm": {"command": "python", "args": ["crm.py"]}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("raw", "lang"),
    [("es", "es"), ("es_CO", "es"), ("en", "en"), ("Spanish_Spain", "es"), ("est", "en")],
)
def test_language(raw: str, lang: str) -> None:
    assert detect_lang({"MCPGOV_LANG": raw}) == lang


@pytest.mark.parametrize("lang", ["en", "es"])
def test_save_key_and_list_never_show_the_value(
    project: Path, capsys: pytest.CaptureFixture[str], lang: str
) -> None:
    assert _guide(project, "3", "my key", "1", "4", "0", lang=lang).run() == 0
    out = capsys.readouterr().out
    assert "MY_KEY: mcpgov://secret/MY_KEY" in out
    assert SECRET not in out
    assert ("La puede usar: crm" if lang == "es" else "Who can use it: crm") in out
    (entry,) = list_secrets(project / guide.VAULT_FILE)
    assert entry["scope"]["allowed_env_servers"] == ["crm"]


def test_bad_name_short_value_and_going_back_store_nothing(project: Path) -> None:
    _guide(project, "3", "ñandú", "3", "good", "", "0").run()
    _guide(project, "3", "good", "1", "0", secret="short").run()
    assert not (project / guide.VAULT_FILE).exists()


def test_existing_key_is_kept_without_a_yes(project: Path) -> None:
    _guide(project, "3", "a key", "1", "0").run()
    before = (project / guide.VAULT_FILE).read_bytes()
    _guide(project, "3", "a key", "n", "0").run()
    assert (project / guide.VAULT_FILE).read_bytes() == before


def test_protect_asks_first_and_keeps_a_copy(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    original = (project / ".mcp.json").read_bytes()
    _guide(project, "2", "n", "0").run()
    assert (project / ".mcp.json").read_bytes() == original
    assert not (project / "mcpgov.yaml").exists()

    _guide(project, "2", "y", "0").run()
    assert "wrap" in (project / ".mcp.json").read_text(encoding="utf-8")
    (copy,) = (project / ".mcpgov").glob("backup-*")
    assert (copy / ".mcp.json").read_bytes() == original
    assert (copy / ".gitignore").read_text(encoding="utf-8") == "*\n"
    assert "Restart your AI app" in capsys.readouterr().out


def test_protect_without_servers_changes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _guide(tmp_path, "2", "0").run()
    assert "no servers in this folder" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_check_explains_every_doctor_group(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from mcpgov import doctor

    buckets = {v for k, v in vars(doctor).items() if k.startswith("BUCKET_") and isinstance(v, str)}
    assert buckets == set(guide._BUCKETS)
    _guide(project, "1", "0", lang="es").run()
    out = capsys.readouterr().out
    assert "Nota: " in out and "Servidores: crm" in out and "Falta protección" in out


def test_blocked_actions_are_newest_first_and_safe_to_print(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / guide.AUDIT_FILE
    log.parent.mkdir()
    rows = [
        {"decision": "allow", "tool": "ok"},
        *({"decision": "deny", "tool": f"t{i}", "ts": "2026-01-02T03:04:05Z"} for i in range(12)),
        {"decision": "deny", "tool": "evil\x1b[2J", "reason": "r\nfake line"},
    ]
    log.write_text("\n".join(["not json", *map(json.dumps, rows)]), encoding="utf-8")
    found = recent_blocks(log)
    assert [r["tool"] for r in found][:2] == ["evil [2J", "t11"] and len(found) == 10
    _guide(tmp_path, "5", "0").run()
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\nfake line" not in out


def test_vault_list_names_tool_field_and_domain() -> None:
    scope = {"allowed_calls": ["db:query:token"], "url_allow_domains": ["api.example.com"]}
    text = format_vault_list([{"name": "K1", "scope": scope}], Path("v"), "en")
    assert "db (tool query, field token)" in text and "api.example.com" in text
    assert "nobody yet" in format_vault_list([{"name": "K1", "scope": {}}], Path("v"), "en")


def test_no_arguments_opens_the_menu_only_for_a_person(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guide, "can_run_menu", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2
    monkeypatch.setattr(guide, "can_run_menu", lambda: True)
    monkeypatch.setattr(guide, "run_menu", lambda: 7)
    assert cli.main([]) == 7
