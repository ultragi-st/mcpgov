"""Tests that keep the documentation in step with the code."""

from __future__ import annotations

import argparse
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from pydantic import BaseModel

from mcpgov import __version__
from mcpgov.analyze import CONTROL_CATALOG
from mcpgov.cli import build_parser, main
from mcpgov.policy import (
    PolicyConfig,
    PolicyDefaults,
    ServerPolicy,
    SigningPolicy,
    TaintPolicy,
    load_policy,
)
from mcpgov.wrap import _ARG_RULE_OPTIONS, load_policy_dict

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGES = sorted([*ROOT.glob("*.md"), *DOCS.glob("*.md"), *(ROOT / "benchmarks").glob("*.md")])
RULE_ID = re.compile(r"\bMCP-(?:SC|CFG|AST|PERM|FLOW|AGENT|INJ|SCHEMA|SKILL)-\d{3}\b")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _rule_ids() -> set[str]:
    sources = (ROOT / "src" / "mcpgov" / name for name in ("analyze.py", "ingest.py", "export.py"))
    return {rule_id for source in sources for rule_id in RULE_ID.findall(_read(source))}


def _anchors(path: Path) -> set[str]:
    """Return the anchors that GitHub gives to the headings of a page."""
    text = re.sub(r"^```.*?^```", "", _read(path), flags=re.M | re.S)
    titles = re.findall(r"^#+ +(.+?) *$", text, flags=re.M)
    return {re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-") for title in titles}


def _sections(path: Path) -> dict[str, str]:
    """Return the text under each heading of level 2 or 3."""
    pattern = r"^#{2,3} +(.+?) *\n(.*?)(?=^#{2,3} |\Z)"
    return {t.lower(): body for t, body in re.findall(pattern, _read(path), re.M | re.S)}


def _commands(
    parser: argparse.ArgumentParser, name: str = ""
) -> Iterator[tuple[str, argparse.ArgumentParser]]:
    groups = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not groups:
        yield name, parser
    for group in groups:
        for sub_name, sub_parser in group.choices.items():
            yield from _commands(sub_parser, f"{name} {sub_name}".strip())


def test_every_rule_has_a_section() -> None:
    headings = set(re.findall(r"^### (MCP-\S+)$", _read(DOCS / "rules.md"), flags=re.M))
    assert headings == _rule_ids()
    assert f"checks {len(headings)} rules" in _read(ROOT / "README.md")
    assert {rule_id.lower() for rule_id in headings} <= _anchors(DOCS / "rules.md")


def test_every_control_of_the_catalog_is_in_the_mapping() -> None:
    text = _read(DOCS / "control-mapping.md")
    missing = [c.control_id for c in CONTROL_CATALOG if f"`{c.control_id}`" not in text]
    assert not missing
    assert f"gives a status to {len(CONTROL_CATALOG)} controls" in text


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_relative_links_resolve(page: Path) -> None:
    for link in re.findall(r"\]\(([^)\s]+)\)", _read(page)):
        if link.startswith("https://"):
            continue
        name, _, anchor = link.partition("#")
        target = (page.parent / name).resolve() if name else page
        assert target.exists(), link
        if anchor:
            assert anchor in _anchors(target), link


def test_every_command_and_option_is_documented() -> None:
    text = _read(DOCS / "cli.md")
    sections = _sections(DOCS / "cli.md")
    seen = 0
    for name, parser in _commands(build_parser()):
        first = name.split()[0]
        body = sections["store secrets" if first == "vault" else first]
        assert f"mcpgov {first}" in text
        for action in parser._actions:
            long_names = [o for o in action.option_strings if o.startswith("--")]
            if long_names and long_names != ["--help"]:
                seen += 1
                assert any(o in body for o in long_names), f"{name}: {long_names}"
    assert seen > 50


@pytest.mark.parametrize(
    ("section", "prefix", "model"),
    [
        ("top level", "", PolicyConfig),
        ("`defaults`", "", PolicyDefaults),
        ("`servers.<name>`", "", ServerPolicy),
        ("`taint` and `signing`", "taint.", TaintPolicy),
        ("`taint` and `signing`", "signing.", SigningPolicy),
    ],
)
def test_policy_keys_and_defaults_are_documented(
    section: str, prefix: str, model: type[BaseModel]
) -> None:
    rows = {
        key: default
        for keys, default in re.findall(
            r"^\| (`.+?) \| (.+?) \|", _sections(DOCS / "cli.md")[section], re.M
        )
        for key in re.findall(r"`(.+?)`", keys)
    }
    for name, field in model.model_fields.items():
        if model is PolicyConfig and name in {"taint", "signing", "defaults", "servers"}:
            continue
        assert prefix + name in rows
        if isinstance(field.default, (bool, int, str)):
            shown = str(field.default).lower() if isinstance(field.default, bool) else field.default
            assert rows[prefix + name] == f"`{shown}`"


def test_checks_and_settings_of_arg_rules_are_documented() -> None:
    table = _sections(DOCS / "cli.md")["checks for `arg_rules`"]
    rows = {
        name: frozenset(re.findall(r"`(.+?)`", settings)) or None
        for names, settings in re.findall(r"^\| (`.+?) \| (.+?) \|", table, re.M)
        for name in re.findall(r"`(.+?)`", names)
    }
    assert rows == _ARG_RULE_OPTIONS


def test_action_inputs_and_outputs_are_documented() -> None:
    action = yaml.safe_load(_read(ROOT / "action.yml"))
    text = _sections(DOCS / "cli.md")["github action"]
    for name, spec in action["inputs"].items():
        assert f"| `{name}` | `{spec['default']}` |" in text
    assert all(f"`{name}`" in text for name in action["outputs"])


def test_example_report_is_what_the_tool_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(ROOT)
    argv = ["audit", "examples", "--out", str(tmp_path), "--format", "annex-iv", "--quiet"]
    assert main(argv) == 0
    date = re.compile(r"(?<=\*\*Date \(UTC\):\*\* )\S+")
    written = date.sub("", _read(tmp_path / "annex-iv.md"))
    assert written == date.sub("", _read(DOCS / "example-annex-iv.md"))


def test_tests_named_in_the_docs_exist() -> None:
    defined = {
        name
        for path in (ROOT / "tests").glob("test_*.py")
        for name in re.findall(r"^def (test_\w+)", _read(path), flags=re.M)
    }
    named = {name for page in PAGES for name in re.findall(r"`(test_\w+)`", _read(page))}
    assert named
    assert named <= defined


def test_install_lines_use_this_version() -> None:
    readme = _read(ROOT / "README.md")
    versions = re.findall(r"ultragi-st/mcpgov@v([0-9][0-9.]*[0-9])", readme)
    assert len(versions) >= 3
    assert set(versions) == {__version__}
    assert f"\n## {__version__} - " in _read(ROOT / "CHANGELOG.md")


def test_policy_example_and_table_of_mistakes(tmp_path: Path) -> None:
    example = re.search(r"```yaml\n(schema_version.*?)```", _read(DOCS / "cli.md"), flags=re.S)
    assert example is not None
    path = tmp_path / "mcpgov.yaml"

    def write(old: str = "", new: str = "") -> None:
        assert old in example[1]
        path.write_text(example[1].replace(old, new) if old else example[1], encoding="utf-8")

    write()
    load_policy_dict(path)
    assert load_policy(path).servers["database"].allow_tools == ["query"]

    # `wrap` and `doctor` refuse the first three mistakes of the table.
    for old, new in (
        ("lockfile:", "lock_file:"),
        ("max_calls_per_minute:", "max_call_per_minute:"),
        ("deny_tools:", "denied_tools:"),
        ("sql_read_only:", "sql_readonly:"),
        ("sql_read_only: {fields: [sql]}", "sql_read_only:"),
    ):
        write(old, new)
        with pytest.raises(ValueError):
            load_policy_dict(path)
        with pytest.raises(ValueError):
            load_policy(path)

    # Both accept the last one: they cannot know the tools of a server.
    write("allow_tools: [query]", "allow_tools: [queri]")
    load_policy_dict(path)
    load_policy(path)
