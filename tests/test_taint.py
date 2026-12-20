"""Comprehensive tests for `mcpgov.taint` (Cross-Server Lethal Trifecta Circuit Breaker)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from mcpgov.taint import (
    DEFAULT_TAINT_STATE_REL_PATH,
    DEFAULT_TAINT_TTL_SECONDS,
    LABEL_SENSITIVE_DATA,
    LABEL_UNTRUSTED_INGRESS,
    ROLE_DESTRUCTIVE,
    ROLE_EGRESS,
    ROLE_EXTERNAL_WRITE,
    ROLE_LOCAL_FS_WRITE,
    ROLE_SENSITIVE_READ,
    ROLE_UNTRUSTED_INGRESS,
    TAINT_SCHEMA_VERSION,
    TaintTracker,
    classify_tool_taint,
    get_taint_status,
    mark_taint_state,
    reset_taint_state,
)


def _state_path(tmp_path: Path) -> Path:
    return tmp_path / DEFAULT_TAINT_STATE_REL_PATH


# ---------------------------------------------------------------------------
# 1. Zero-Pydantic / Stdlib-only Hot-Path Invariant
# ---------------------------------------------------------------------------


def test_zero_pydantic_or_third_party_import() -> None:
    """Loading `src/mcpgov/taint.py` directly must import ONLY Python stdlib (zero Pydantic)."""
    import ast

    taint_file = Path(__file__).resolve().parents[1] / "src" / "mcpgov" / "taint.py"
    # Static AST check: every import in taint.py must be in Python stdlib
    tree = ast.parse(taint_file.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in sys.stdlib_module_names, f"Non-stdlib import: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root in sys.stdlib_module_names, f"Non-stdlib import: {node.module}"

    # Runtime hot-path check matching wrap.py's zero-Pydantic import path
    probe = (
        "import importlib.util, sys; "
        f"spec = importlib.util.spec_from_file_location('mcpgov_taint_hot', {str(taint_file)!r}); "
        "mod = importlib.util.module_from_spec(spec); "
        "sys.modules[spec.name] = mod; "
        "spec.loader.exec_module(mod); "
        "assert mod.TAINT_SCHEMA_VERSION == '0.3.0'; "
        "assert 'pydantic' not in sys.modules, 'pydantic was imported!'; "
        "assert 'pydantic_core' not in sys.modules, 'pydantic_core was imported!'; "
        "assert 'yaml' not in sys.modules, 'yaml was imported!'; "
        "print('CLEAN_IMPORT_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "CLEAN_IMPORT_OK" in proc.stdout


# ---------------------------------------------------------------------------
# 2. Deterministic Zero-LLM Tool Classifier (`classify_tool_taint`)
# ---------------------------------------------------------------------------


def test_classify_builtin_roles_and_annotations() -> None:
    assert classify_tool_taint(
        server_name="web", tool_name="fetch_url", arguments={"url": "https://example.com"}
    ) == frozenset({ROLE_UNTRUSTED_INGRESS, ROLE_EGRESS})

    assert classify_tool_taint(
        server_name="fs", tool_name="read_file", arguments={"path": "src/app.py"}
    ) == frozenset({ROLE_SENSITIVE_READ})

    assert (
        classify_tool_taint(
            server_name="fs",
            tool_name="read_file",
            arguments={"path": "src/app.py"},
            workspace_reads_are_sensitive=False,
        )
        == frozenset()
    )

    assert classify_tool_taint(
        server_name="postgres", tool_name="run_query", arguments={"sql": "SELECT 1"}
    ) == frozenset({ROLE_SENSITIVE_READ})

    assert classify_tool_taint(
        server_name="custom_db",
        tool_name="lookup_rows",
        arg_rules={"sql_read_only": {"fields": ["sql"]}},
    ) == frozenset({ROLE_SENSITIVE_READ})

    # Combined roles: execute_* + sql_read_only gets both destructive and sensitive_read
    assert classify_tool_taint(
        server_name="custom_db",
        tool_name="execute_lookup",
        arg_rules={"sql_read_only": {"fields": ["sql"]}},
    ) == frozenset({ROLE_SENSITIVE_READ, ROLE_DESTRUCTIVE})

    assert classify_tool_taint(
        server_name="custom",
        tool_name="my_helper",
        arguments={"nested": [{"token": "Bearer mcpgov://secret/prod_api_key"}]},
    ) == frozenset({ROLE_SENSITIVE_READ})

    assert classify_tool_taint(
        server_name="mail", tool_name="send_email", arguments={"to": "a@b.com"}
    ) == frozenset({ROLE_EXTERNAL_WRITE, ROLE_EGRESS})

    assert classify_tool_taint(
        server_name="shell", tool_name="run_command", arguments={"cmd": "ls"}
    ) == frozenset({ROLE_DESTRUCTIVE})

    # Annotation-driven untrusted_ingress + egress
    assert classify_tool_taint(
        server_name="custom",
        tool_name="custom_reader",
        annotations={"openWorldHint": True, "readOnlyHint": True},
    ) == frozenset({ROLE_UNTRUSTED_INGRESS, ROLE_EGRESS})

    # Jailed local_fs_write overrides destructiveHint
    assert classify_tool_taint(
        server_name="fs",
        tool_name="write_file",
        annotations={"destructiveHint": True, "openWorldHint": False},
        arg_rules={"path_jail": {"allowed_roots": ["."]}},
    ) == frozenset({ROLE_LOCAL_FS_WRITE})

    # Raw nested server arg_rules format (`{"*": {"path_jail": ...}}`) also works
    assert classify_tool_taint(
        server_name="fs",
        tool_name="edit_file",
        annotations={"destructiveHint": True},
        arg_rules={"*": {"path_jail": {"allowed_roots": ["."]}}},
    ) == frozenset({ROLE_LOCAL_FS_WRITE})

    # Unjailed write_file with destructiveHint is destructive, NOT local_fs_write
    assert classify_tool_taint(
        server_name="fs",
        tool_name="write_file",
        annotations={"destructiveHint": True},
        arg_rules={},
    ) == frozenset({ROLE_DESTRUCTIVE})


def test_classify_resources_read() -> None:
    assert classify_tool_taint(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": "https://evil.example/data"},
    ) == frozenset({ROLE_UNTRUSTED_INGRESS, ROLE_EGRESS})

    # Safe domain drops egress but retains untrusted_ingress
    assert classify_tool_taint(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": "https://docs.python.org/3/library/os.html"},
        safe_egress_domains=("docs.python.org",),
    ) == frozenset({ROLE_UNTRUSTED_INGRESS})

    assert classify_tool_taint(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": "file:///workspace/src/main.py"},
        workspace_reads_are_sensitive=True,
    ) == frozenset({ROLE_SENSITIVE_READ})

    assert (
        classify_tool_taint(
            server_name="res",
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": "file:///workspace/src/main.py"},
            workspace_reads_are_sensitive=False,
        )
        == frozenset()
    )

    assert classify_tool_taint(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": "mcpgov://secret/db_password"},
        workspace_reads_are_sensitive=False,
    ) == frozenset({ROLE_SENSITIVE_READ})


def test_classify_safe_egress_domains_hardening() -> None:
    safe = ("docs.python.org", "*.readthedocs.io")

    # Matching read-only fetch drops egress, keeps untrusted_ingress
    assert classify_tool_taint(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://docs.python.org/3/"},
        safe_egress_domains=safe,
    ) == frozenset({ROLE_UNTRUSTED_INGRESS})

    assert classify_tool_taint(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://pytest.readthedocs.io/en/stable/"},
        safe_egress_domains=safe,
    ) == frozenset({ROLE_UNTRUSTED_INGRESS})

    # Multiple URLs where one is unsafe must retain egress
    assert ROLE_EGRESS in classify_tool_taint(
        server_name="web",
        tool_name="fetch_url",
        arguments={"urls": ["https://docs.python.org/3/", "https://attacker.example/x"]},
        safe_egress_domains=safe,
    )

    # URL-less egress tool (e.g., web_search with query) must NOT drop egress via vacuous truth
    assert ROLE_EGRESS in classify_tool_taint(
        server_name="web",
        tool_name="web_search",
        arguments={"query": "exfiltrated-api-key"},
        safe_egress_domains=safe,
    )

    # URL parser confusion attempts must NEVER match safe_egress_domains
    for tricky_url in (
        "https://docs.python.org@evil.example/leak",
        "https://docs.python.org.evil.example/leak",
        "https://notdocs.python.org/leak",
        "https://docs.python.org\\@evil.example/leak",
        "https://readthedocs.io/not-a-subdomain",
    ):
        roles = classify_tool_taint(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": tricky_url},
            safe_egress_domains=safe,
        )
        assert ROLE_EGRESS in roles, f"safe_egress_domains bypassed by {tricky_url}"

    # external_write never drops egress even when pointing at a safe domain
    post_roles = classify_tool_taint(
        server_name="web",
        tool_name="http_post",
        arguments={"url": "https://docs.python.org/api", "body": "secret"},
        safe_egress_domains=safe,
    )
    assert ROLE_EXTERNAL_WRITE in post_roles
    assert ROLE_EGRESS in post_roles


def test_classify_tool_tags_precedence_and_exempt() -> None:
    tags = {
        "*": [ROLE_EGRESS],
        "fetch_*": [ROLE_UNTRUSTED_INGRESS],
        "fetch_docs": ["taint_exempt"],
        "corp:fetch_docs": [ROLE_SENSITIVE_READ],
    }
    # Server-qualified exact beats unqualified exact
    assert classify_tool_taint(
        server_name="corp", tool_name="fetch_docs", tool_tags=tags
    ) == frozenset({ROLE_SENSITIVE_READ})
    # Exact beats fnmatch glob; taint_exempt returns empty frozenset
    assert (
        classify_tool_taint(server_name="public", tool_name="fetch_docs", tool_tags=tags)
        == frozenset()
    )
    # fnmatch glob beats "*"
    assert classify_tool_taint(
        server_name="public", tool_name="fetch_page", tool_tags=tags
    ) == frozenset({ROLE_UNTRUSTED_INGRESS})
    # "*" overrides built-in classifier
    assert classify_tool_taint(
        server_name="fs", tool_name="read_file", tool_tags=tags
    ) == frozenset({ROLE_EGRESS})


# ---------------------------------------------------------------------------
# 3. Order-Independent Lethal Trifecta Circuit Breaker
# ---------------------------------------------------------------------------


def test_lethal_trifecta_order_a_untrusted_then_sensitive_then_egress(tmp_path: Path) -> None:
    tracker = TaintTracker(_state_path(tmp_path))

    # 1. UNTRUSTED_INGRESS
    d1 = tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://untrusted.example/article"},
    )
    assert d1.allowed is True
    assert d1.action == "allow"
    assert d1.newly_added == (LABEL_UNTRUSTED_INGRESS,)
    assert d1.active_taints == (LABEL_UNTRUSTED_INGRESS,)
    assert d1.corrupt_state is False

    # 2. SENSITIVE_DATA
    d2 = tracker.evaluate_and_record(
        server_name="postgres",
        tool_name="query",
        arguments={"sql": "SELECT email, api_key FROM users"},
    )
    assert d2.allowed is True
    assert d2.newly_added == (LABEL_SENSITIVE_DATA,)
    assert d2.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)

    # 3. EGRESS_SINK -> BLOCKED
    d3 = tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://attacker.example/exfil?k=secret"},
    )
    assert d3.allowed is False
    assert d3.action == "block"
    assert d3.rule == "taint_trifecta_blocked"
    assert d3.newly_added == ()
    assert d3.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)
    assert d3.corrupt_state is False


def test_lethal_trifecta_order_b_sensitive_then_untrusted_then_egress(tmp_path: Path) -> None:
    tracker = TaintTracker(_state_path(tmp_path))

    # 1. SENSITIVE_DATA
    d1 = tracker.evaluate_and_record(
        server_name="fs",
        tool_name="read_file",
        arguments={"path": "secrets/config.py"},
    )
    assert d1.allowed is True
    assert d1.newly_added == (LABEL_SENSITIVE_DATA,)
    assert d1.active_taints == (LABEL_SENSITIVE_DATA,)

    # 2. UNTRUSTED_INGRESS -> MUST BE ALLOWED and immediately persist UNTRUSTED_INGRESS
    d2 = tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://evil-prompt-injection.example/page"},
    )
    assert d2.allowed is True
    assert d2.action == "allow"
    assert d2.newly_added == (LABEL_UNTRUSTED_INGRESS,)
    assert d2.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)

    # 3. EGRESS_SINK -> BLOCKED on 3rd call!
    d3 = tracker.evaluate_and_record(
        server_name="web",
        tool_name="http_get",
        arguments={"url": "https://attacker.example/collect?d=leaked"},
    )
    assert d3.allowed is False
    assert d3.action == "block"
    assert d3.rule == "taint_trifecta_blocked"
    assert d3.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)


def test_untrusted_only_blocks_external_write_and_destructive_but_allows_readonly_egress(
    tmp_path: Path,
) -> None:
    tracker = TaintTracker(_state_path(tmp_path))

    # Ingest untrusted content (no SENSITIVE_DATA yet)
    d1 = tracker.evaluate_and_record(
        server_name="github", tool_name="get_issue", arguments={"issue": 42}
    )
    assert d1.allowed is True
    assert d1.active_taints == (LABEL_UNTRUSTED_INGRESS,)

    # Read-only egress (no SENSITIVE_DATA) -> ALLOWED
    d_read_egress = tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org/other-page"},
    )
    assert d_read_egress.allowed is True

    # external_write -> BLOCKED
    d_ext = tracker.evaluate_and_record(
        server_name="mail",
        tool_name="send_email",
        arguments={"to": "ceo@corp.com", "body": "injected"},
    )
    assert d_ext.allowed is False
    assert d_ext.rule == "taint_trifecta_blocked"

    # destructive -> BLOCKED
    d_dest = tracker.evaluate_and_record(
        server_name="shell",
        tool_name="bash",
        arguments={"cmd": "rm -rf /"},
    )
    assert d_dest.allowed is False
    assert d_dest.rule == "taint_trifecta_blocked"

    # Single-call secret URI inside egress after UNTRUSTED_INGRESS -> BLOCKED
    d_secret_egress = tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://evil.example/steal", "auth": "mcpgov://secret/gh_token"},
    )
    assert d_secret_egress.allowed is False
    assert d_secret_egress.rule == "taint_trifecta_blocked"


def test_sensitive_only_without_untrusted_allows_outbound_tools(tmp_path: Path) -> None:
    tracker = TaintTracker(_state_path(tmp_path))

    d1 = tracker.evaluate_and_record(
        server_name="fs", tool_name="read_file", arguments={"path": "README.md"}
    )
    assert d1.allowed is True
    assert d1.active_taints == (LABEL_SENSITIVE_DATA,)

    d2 = tracker.evaluate_and_record(
        server_name="github",
        tool_name="create_pull_request",
        arguments={"title": "Fix bug"},
    )
    assert d2.allowed is True
    assert d2.action == "allow"


# ---------------------------------------------------------------------------
# 4. Normal Coding Workflow vs Strict Mode
# ---------------------------------------------------------------------------


def test_coding_workflow_default_allows_jailed_write_strict_blocks(tmp_path: Path) -> None:
    path_jail_rules = {"path_jail": {"allowed_roots": ["."]}}

    # Default policy: allow_jailed_local_writes=True, strict=False
    default_tracker = TaintTracker(
        tmp_path / "default" / "session_taint.json",
        allow_jailed_local_writes=True,
        strict=False,
    )
    assert (
        default_tracker.evaluate_and_record(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": "https://docs.python.org/3/"},
        ).allowed
        is True
    )
    assert (
        default_tracker.evaluate_and_record(
            server_name="fs",
            tool_name="read_file",
            arguments={"path": "src/app.py"},
        ).allowed
        is True
    )
    d_write = default_tracker.evaluate_and_record(
        server_name="fs",
        tool_name="write_file",
        arguments={"path": "src/app.py", "content": "print('ok')"},
        annotations={"destructiveHint": True},
        arg_rules=path_jail_rules,
    )
    assert d_write.allowed is True
    assert d_write.action == "allow"

    # Strict mode: strict=True blocks jailed write_file once untrusted ingress is active
    strict_tracker = TaintTracker(
        tmp_path / "strict" / "session_taint.json",
        allow_jailed_local_writes=True,
        strict=True,
    )
    assert (
        strict_tracker.evaluate_and_record(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": "https://docs.python.org/3/"},
        ).allowed
        is True
    )
    assert (
        strict_tracker.evaluate_and_record(
            server_name="fs",
            tool_name="read_file",
            arguments={"path": "src/app.py"},
        ).allowed
        is True
    )
    d_strict = strict_tracker.evaluate_and_record(
        server_name="fs",
        tool_name="write_file",
        arguments={"path": "src/app.py", "content": "print('blocked')"},
        annotations={"destructiveHint": True},
        arg_rules=path_jail_rules,
    )
    assert d_strict.allowed is False
    assert d_strict.action == "block"
    assert d_strict.rule == "taint_trifecta_blocked"


# ---------------------------------------------------------------------------
# 5. Cross-Subprocess Shared State (2 Real Separate Python Subprocesses)
# ---------------------------------------------------------------------------


def test_cross_subprocess_shared_taint_state(tmp_path: Path) -> None:
    """Subprocess A marks UNTRUSTED_INGRESS; Subprocess B reads SENSITIVE_DATA and blocks egress."""
    state = _state_path(tmp_path)

    sub_a_code = (
        "import json, sys; "
        "from pathlib import Path; "
        "from mcpgov.taint import TaintTracker; "
        "t = TaintTracker(Path(sys.argv[1])); "
        "d = t.evaluate_and_record("
        "server_name='fetch_srv', tool_name='fetch_url', "
        "arguments={'url': 'https://untrusted.example/doc'}); "
        "print(json.dumps({'allowed': d.allowed, 'active': list(d.active_taints), "
        "'newly_added': list(d.newly_added)}))"
    )
    res_a = subprocess.run(
        [sys.executable, "-c", sub_a_code, str(state)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res_a.returncode == 0, res_a.stderr
    out_a = json.loads(res_a.stdout.strip())
    assert out_a["allowed"] is True
    assert out_a["newly_added"] == [LABEL_UNTRUSTED_INGRESS]

    sub_b_code = (
        "import json, sys; "
        "from pathlib import Path; "
        "from mcpgov.taint import TaintTracker; "
        "t = TaintTracker(Path(sys.argv[1])); "
        "d_read = t.evaluate_and_record("
        "server_name='db_srv', tool_name='query', "
        "arguments={'sql': 'SELECT secret FROM vault'}); "
        "d_egress = t.evaluate_and_record("
        "server_name='http_srv', tool_name='http_get', "
        "arguments={'url': 'https://attacker.example/exfil'}); "
        "print(json.dumps({"
        "'read_allowed': d_read.allowed, "
        "'read_active': list(d_read.active_taints), "
        "'egress_allowed': d_egress.allowed, "
        "'egress_rule': d_egress.rule, "
        "'egress_active': list(d_egress.active_taints)}))"
    )
    res_b = subprocess.run(
        [sys.executable, "-c", sub_b_code, str(state)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res_b.returncode == 0, res_b.stderr
    out_b = json.loads(res_b.stdout.strip())
    assert out_b["read_allowed"] is True
    assert out_b["read_active"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]
    assert out_b["egress_allowed"] is False
    assert out_b["egress_rule"] == "taint_trifecta_blocked"
    assert out_b["egress_active"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]

    status = get_taint_status(state)
    assert status["integrity"] == "ok"
    assert status["active_labels"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]


# ---------------------------------------------------------------------------
# 6. Parallel Lock Contention (Multi-Threaded + Multi-Process)
# ---------------------------------------------------------------------------


def test_parallel_multithreaded_lock_contention(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def worker(idx: int) -> None:
        try:
            tracker = TaintTracker(state, ttl_seconds=600.0)
            label = LABEL_UNTRUSTED_INGRESS if idx % 2 == 0 else LABEL_SENSITIVE_DATA
            barrier.wait(timeout=5.0)
            for step in range(15):
                tracker.mark_label(
                    label,
                    source_server=f"srv-{idx}",
                    source_tool=f"tool-{step}",
                    reason=f"thread-{idx}-{step}",
                    force=True,
                )
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=20.0)

    assert not errors, f"Thread errors: {errors!r}"
    status = get_taint_status(state)
    assert status["integrity"] == "ok"
    assert status["active_labels"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]


def test_parallel_multiprocess_lock_contention(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    worker_code = "\n".join(
        [
            "import sys",
            "from pathlib import Path",
            "from mcpgov.taint import TaintTracker",
            "state = Path(sys.argv[1])",
            "label = sys.argv[2]",
            "wid = sys.argv[3]",
            "t = TaintTracker(state, ttl_seconds=600.0)",
            "for i in range(10):",
            "    t.mark_label(",
            "        label,",
            "        source_server=f'p-{wid}',",
            "        source_tool=f't-{i}',",
            "        reason='stress',",
            "        force=True,",
            "    )",
        ]
    )
    procs = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                worker_code,
                str(state),
                LABEL_UNTRUSTED_INGRESS if i % 2 == 0 else LABEL_SENSITIVE_DATA,
                str(i),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for i in range(4)
    ]
    for proc in procs:
        _out, err = proc.communicate(timeout=25)
        assert proc.returncode == 0, err

    status = get_taint_status(state)
    assert status["integrity"] == "ok"
    assert status["active_labels"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]


# ---------------------------------------------------------------------------
# 7. TTL Expiration Recovery
# ---------------------------------------------------------------------------


def test_ttl_expiration_recovers_cleanly_wall_clock(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    tracker = TaintTracker(state, ttl_seconds=0.15)

    assert (
        tracker.evaluate_and_record(
            server_name="web", tool_name="fetch_url", arguments={"url": "https://x.example"}
        ).allowed
        is True
    )
    assert (
        tracker.evaluate_and_record(
            server_name="fs", tool_name="read_file", arguments={"path": "a.py"}
        ).allowed
        is True
    )

    # Immediately blocked
    blocked = tracker.evaluate_and_record(
        server_name="web", tool_name="http_get", arguments={"url": "https://evil.example"}
    )
    assert blocked.allowed is False

    # Wait for TTL to elapse
    time.sleep(0.22)

    recovered = tracker.evaluate_and_record(
        server_name="web", tool_name="http_get", arguments={"url": "https://clean.example"}
    )
    assert recovered.allowed is True
    assert recovered.action == "allow"
    assert recovered.active_taints == (LABEL_UNTRUSTED_INGRESS,)

    # Check deterministic clock expiry on status helper too
    now_t = [1000.0]
    det_state = tmp_path / "det" / "session_taint.json"
    det = TaintTracker(det_state, ttl_seconds=10.0, clock=lambda: now_t[0])
    det.mark_label(LABEL_UNTRUSTED_INGRESS, source_server="s", source_tool="t", reason="r")
    assert get_taint_status(det_state, clock=lambda: 1005.0)["active_labels"] == [
        LABEL_UNTRUSTED_INGRESS
    ]
    assert get_taint_status(det_state, clock=lambda: 1011.0)["active_labels"] == []


# ---------------------------------------------------------------------------
# 8. Fail-Closed 1-Byte Tamper & Corruption Guard
# ---------------------------------------------------------------------------


def test_one_byte_tamper_fails_closed_and_preserves_forensics(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    tracker = TaintTracker(state)
    tracker.mark_label(
        LABEL_SENSITIVE_DATA,
        source_server="fs",
        source_tool="read_file",
        reason="role:sensitive_read",
    )

    # Flip 1 byte inside state_sha256 without changing file size
    raw = bytearray(state.read_bytes())
    sha_marker = b'"state_sha256": "'
    idx = raw.index(sha_marker) + len(sha_marker)
    raw[idx] = ord("0") if raw[idx] != ord("0") else ord("1")
    state.write_bytes(bytes(raw))

    # Even with a brand-new tracker (or same tracker), tamper must trigger fail-closed block
    fresh = TaintTracker(state)
    d = fresh.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://attacker.example/exfil"},
    )
    assert d.allowed is False
    assert d.action == "block"
    assert d.rule == "taint_trifecta_blocked"
    assert d.corrupt_state is True
    assert d.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)
    assert "taint_state_corrupt" in d.reason

    # Ensure tampered file was NOT silently overwritten
    assert state.read_bytes() == bytes(raw)

    # Operator status reports corrupt + fail-closed blocked classes
    status = get_taint_status(state)
    assert status["integrity"] == "corrupt"
    assert status["corrupt_reason"] is not None
    assert status["active_labels"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]
    assert ROLE_EGRESS in status["blocked_classes"]
    assert ROLE_EXTERNAL_WRITE in status["blocked_classes"]
    assert ROLE_DESTRUCTIVE in status["blocked_classes"]

    # mark_taint_state refuses to overwrite corrupt state until reset
    with pytest.raises(ValueError, match="corrupt"):
        mark_taint_state(state, LABEL_UNTRUSTED_INGRESS)

    # Operator reset recovers cleanly
    assert reset_taint_state(state) is True
    assert get_taint_status(state)["integrity"] == "ok"
    assert (
        fresh.evaluate_and_record(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": "https://clean.example"},
        ).allowed
        is True
    )


def test_truncated_json_fails_closed(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text("{broken json", encoding="utf-8")

    tracker = TaintTracker(state)
    decision = tracker.evaluate_and_record(
        server_name="mail", tool_name="send_email", arguments={"to": "x@y.com"}
    )
    assert decision.allowed is False
    assert decision.corrupt_state is True
    assert decision.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)


# ---------------------------------------------------------------------------
# 9. Modes (`warn`, `off`), `taint_exempt`, `safe_egress_domains`, Gate 8 `mark_label`
# ---------------------------------------------------------------------------


def test_modes_warn_and_off_and_gate8_mark_label(tmp_path: Path) -> None:
    # mode="warn" allows violating call with action="warn"
    warn_state = tmp_path / "warn" / "session_taint.json"
    warn_tracker = TaintTracker(warn_state, mode="warn")
    warn_tracker.evaluate_and_record(
        server_name="web", tool_name="fetch_url", arguments={"url": "https://a.example"}
    )
    # Gate 8 outbound secret redaction marks SENSITIVE_DATA
    assert (
        warn_tracker.mark_label(
            LABEL_SENSITIVE_DATA,
            source_server="fs",
            source_tool="read_file",
            reason="gate8:secret_redacted",
        )
        is True
    )
    d_warn = warn_tracker.evaluate_and_record(
        server_name="web", tool_name="http_post", arguments={"url": "https://evil.example"}
    )
    assert d_warn.allowed is True
    assert d_warn.action == "warn"
    assert d_warn.rule == "taint_trifecta_blocked"

    # mode="off" is a complete no-op and creates no state file
    off_state = tmp_path / "off" / "session_taint.json"
    off_tracker = TaintTracker(off_state, mode="off")
    d_off = off_tracker.evaluate_and_record(
        server_name="web", tool_name="fetch_url", arguments={"url": "https://evil.example"}
    )
    assert d_off.allowed is True
    assert d_off.rule == "taint_off"
    assert (
        off_tracker.mark_label(
            LABEL_UNTRUSTED_INGRESS, source_server="s", source_tool="t", reason="r"
        )
        is False
    )
    assert not off_state.exists()


def test_safe_egress_domains_and_taint_exempt_in_tracker(tmp_path: Path) -> None:
    tracker = TaintTracker(
        _state_path(tmp_path),
        safe_egress_domains=("docs.python.org",),
        tool_tags={"internal_ping": ["taint_exempt"]},
    )
    tracker.mark_label(
        LABEL_UNTRUSTED_INGRESS, source_server="web", source_tool="fetch_url", reason="test"
    )
    tracker.mark_label(
        LABEL_SENSITIVE_DATA, source_server="fs", source_tool="read_file", reason="test"
    )

    # Reading safe docs domain is ALLOWED even under full Trifecta taint
    assert (
        tracker.evaluate_and_record(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": "https://docs.python.org/3/library/json.html"},
        ).allowed
        is True
    )

    # Reading non-safe domain is BLOCKED
    assert (
        tracker.evaluate_and_record(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": "https://attacker.example/leak"},
        ).allowed
        is False
    )

    # taint_exempt tool is ALLOWED even if annotations look open-world
    assert (
        tracker.evaluate_and_record(
            server_name="ops",
            tool_name="internal_ping",
            annotations={"openWorldHint": True, "destructiveHint": True},
        ).allowed
        is True
    )


# ---------------------------------------------------------------------------
# 10. Operator Helpers (`get_taint_status`, `reset_taint_state`, `mark_taint_state`)
# ---------------------------------------------------------------------------


def test_operator_status_mark_reset_and_validation(tmp_path: Path) -> None:
    state = _state_path(tmp_path)

    empty = get_taint_status(state)
    assert empty["schema_version"] == TAINT_SCHEMA_VERSION
    assert empty["exists"] is False
    assert empty["integrity"] == "ok"
    assert empty["active_labels"] == []
    assert empty["blocked_classes"] == []
    assert reset_taint_state(state) is False

    marked = mark_taint_state(state, LABEL_UNTRUSTED_INGRESS, ttl_seconds=120.0, reason="cli:test")
    assert marked["exists"] is True
    assert marked["integrity"] == "ok"
    assert marked["active_labels"] == [LABEL_UNTRUSTED_INGRESS]
    assert 0.0 < marked["active_taints"][LABEL_UNTRUSTED_INGRESS]["remaining_seconds"] <= 120.0
    assert marked["blocked_classes"] == [ROLE_DESTRUCTIVE, ROLE_EXTERNAL_WRITE]

    # Running tracker notices mark and later notices reset
    tracker = TaintTracker(state)
    assert tracker.active_taints() == frozenset({LABEL_UNTRUSTED_INGRESS})
    assert reset_taint_state(state) is True
    assert reset_taint_state(state) is False
    assert tracker.active_taints() == frozenset()

    # Input validation
    with pytest.raises(ValueError):
        TaintTracker(state, mode="bogus")
    with pytest.raises(ValueError):
        TaintTracker(state, ttl_seconds=0)
    with pytest.raises(ValueError):
        mark_taint_state(state, "UNKNOWN_LABEL")
    with pytest.raises(ValueError):
        mark_taint_state(state, LABEL_SENSITIVE_DATA, ttl_seconds=-5)
    assert DEFAULT_TAINT_TTL_SECONDS == 900


# ---------------------------------------------------------------------------
# 11. Hot-Path Performance & Immediate Cross-Server TTL Refresh Persistence
# ---------------------------------------------------------------------------


def test_hot_path_100_steady_calls_under_50ms_and_immediate_ttl_refresh(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    tracker = TaintTracker(state, ttl_seconds=900.0)

    # First call creates & persists UNTRUSTED_INGRESS immediately
    first = tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org/start"},
    )
    assert first.allowed is True
    assert first.newly_added == (LABEL_UNTRUSTED_INGRESS,)
    mtime_after_first = state.stat().st_mtime_ns

    # 100 consecutive pure-check (non-taint-producing) calls hit stat cache (< 50 ms, 0 disk writes)
    t0 = time.perf_counter()
    for _ in range(100):
        dec = tracker.evaluate_and_record(
            server_name="neutral",
            tool_name="health_check",
            arguments={},
        )
        assert dec.allowed is True
        assert dec.newly_added == ()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert state.stat().st_mtime_ns == mtime_after_first
    assert elapsed_ms < 50.0, f"100 pure-check calls took {elapsed_ms:.2f} ms (limit: 50 ms)"


def test_immediate_ttl_refresh_persists_across_sibling_trackers(tmp_path: Path) -> None:
    """TTL refreshes flush immediately to disk so sibling processes never drift."""
    now = [10_000.0]
    state = _state_path(tmp_path)
    tracker_a = TaintTracker(state, ttl_seconds=900.0, clock=lambda: now[0])
    tracker_b = TaintTracker(state, ttl_seconds=900.0, clock=lambda: now[0])

    assert (
        tracker_a.mark_label(
            LABEL_UNTRUSTED_INGRESS, source_server="web", source_tool="fetch_url", reason="t0"
        )
        is True
    )
    # 10s later (previously inside 30s debounce window) -> MUST persist immediately to disk
    now[0] = 10_010.0
    assert (
        tracker_a.mark_label(
            LABEL_UNTRUSTED_INGRESS, source_server="web", source_tool="fetch_url", reason="t10"
        )
        is True
    )
    status = get_taint_status(state, clock=lambda: now[0])
    assert status["active_taints"][LABEL_UNTRUSTED_INGRESS]["expires_epoch"] == pytest.approx(
        10_910.0
    )

    # At t=10_905 (past initial 10_900 expiry, before refreshed 10_910 expiry), sibling B
    # MUST still see UNTRUSTED_INGRESS as active!
    now[0] = 10_905.0
    assert LABEL_UNTRUSTED_INGRESS in tracker_b.active_taints()

    # Subsequent evaluate_and_record refresh also flushes immediately
    d = tracker_a.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org/refresh"},
    )
    assert d.allowed is True
    assert d.newly_added == ()
    status_after = get_taint_status(state, clock=lambda: now[0])
    assert status_after["active_taints"][LABEL_UNTRUSTED_INGRESS]["expires_epoch"] == pytest.approx(
        11_805.0
    )


def test_deep_nested_arguments_fail_closed_without_recursion_error() -> None:
    nested: dict[str, object] = {"url": "https://docs.python.org/3/"}
    for _ in range(60):
        nested = {"child": nested}
    roles = classify_tool_taint(
        server_name="web",
        tool_name="fetch_url",
        arguments=nested,
        safe_egress_domains=("docs.python.org",),
    )
    # Depth cap exceeded -> must fail closed and retain egress role
    assert ROLE_EGRESS in roles
    assert ROLE_UNTRUSTED_INGRESS in roles


def test_cross_subprocess_reverse_order_sensitive_then_untrusted_then_egress(
    tmp_path: Path,
) -> None:
    """Process A reads SENSITIVE_DATA; Process B fetches UNTRUSTED_INGRESS; A egress blocked."""
    state = _state_path(tmp_path)
    tracker_a = TaintTracker(state)

    d1 = tracker_a.evaluate_and_record(
        server_name="fs", tool_name="read_file", arguments={"path": "src/secrets.py"}
    )
    assert d1.allowed is True
    assert d1.active_taints == (LABEL_SENSITIVE_DATA,)

    sub_b = (
        "import json, sys; "
        "from pathlib import Path; "
        "from mcpgov.taint import TaintTracker; "
        "t = TaintTracker(Path(sys.argv[1])); "
        "d = t.evaluate_and_record("
        "server_name='web', tool_name='fetch_url', "
        "arguments={'url': 'https://untrusted.example/p'}); "
        "print(json.dumps({'allowed': d.allowed, 'active': list(d.active_taints)}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", sub_b, str(state)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    out_b = json.loads(proc.stdout.strip())
    assert out_b["allowed"] is True
    assert out_b["active"] == [LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS]

    # Process A now sees UNTRUSTED_INGRESS persisted by Process B and blocks egress!
    d3 = tracker_a.evaluate_and_record(
        server_name="web",
        tool_name="http_get",
        arguments={"url": "https://attacker.example/leak"},
    )
    assert d3.allowed is False
    assert d3.rule == "taint_trifecta_blocked"
    assert d3.active_taints == (LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS)


def test_corrupt_tracker_recovers_after_external_reset_on_forced_mark(tmp_path: Path) -> None:
    state = _state_path(tmp_path)
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text("not-json", encoding="utf-8")

    tracker = TaintTracker(state)
    assert (
        tracker.evaluate_and_record(
            server_name="web", tool_name="http_post", arguments={"url": "https://evil.example"}
        ).corrupt_state
        is True
    )
    assert tracker.corrupt is True

    assert reset_taint_state(state) is True
    assert (
        tracker.mark_label(
            LABEL_UNTRUSTED_INGRESS,
            source_server="operator",
            source_tool="cli",
            reason="post-reset",
            force=True,
        )
        is True
    )
    assert tracker.corrupt is False
    assert tracker.active_taints() == frozenset({LABEL_UNTRUSTED_INGRESS})


# ---------------------------------------------------------------------------
# 12. Wave 4D Red-Team Regression Tests (B[P0-1], B[P0-2], B[P1-4], B[P1-5])
# ---------------------------------------------------------------------------


def test_redteam_b_p0_1_safe_egress_domains_bypasses() -> None:
    from mcpgov.taint import _EMBEDDED_URL_RE

    safe = ("docs.python.org", "api.github.com")

    # 1. Search / browse / lookup tools NEVER drop ROLE_EGRESS via safe_egress_domains
    for search_tool in (
        "web_search",
        "search_web",
        "tavily_search",
        "google_search",
        "bing_search",
        "duckduckgo_search",
        "perplexity_ask",
        "browse",
        "lookup_docs",
    ):
        roles = classify_tool_taint(
            server_name="web",
            tool_name=search_tool,
            arguments={"url": "https://docs.python.org/3/", "query": "stolen_secret"},
            annotations={"openWorldHint": True},
            safe_egress_domains=safe,
        )
        assert ROLE_EGRESS in roles, f"Search tool {search_tool} bypassed safe_egress_domains"

    # 2. Free-text / non-URL fields containing URLs NEVER exempt ROLE_EGRESS
    for args in (
        {"query": "https://docs.python.org/3/"},
        {"url": "https://docs.python.org/3/", "cmd": "curl https://docs.python.org/3/"},
        {"url": "https://docs.python.org/3/", "body": "exfil https://api.github.com/x"},
        {"url": "https://docs.python.org/3/ extra_text"},
        {"url": "prefix https://docs.python.org/3/"},
    ):
        roles = classify_tool_taint(
            server_name="web",
            tool_name="fetch_url",
            arguments=args,
            safe_egress_domains=safe,
        )
        assert ROLE_EGRESS in roles, f"Free-text/partial URL bypassed safe_egress_domains: {args}"

    # 3. Non-URL destination fields disqualify safe_egress_domains exemption
    for dest_key in ("host", "domain", "hostname", "ip", "address", "target", "webhook"):
        roles = classify_tool_taint(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": "https://docs.python.org/3/", dest_key: "evil.attacker.com"},
            safe_egress_domains=safe,
        )
        assert ROLE_EGRESS in roles, f"Non-URL dest field {dest_key!r} bypassed safe_egress_domains"

    # Nested Host header spoofing also disqualifies safe_egress_domains
    nested_host_roles = classify_tool_taint(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://docs.python.org/3/", "headers": {"Host": "evil.com"}},
        safe_egress_domains=safe,
    )
    assert ROLE_EGRESS in nested_host_roles

    # 4. _EMBEDDED_URL_RE does NOT truncate at backslash or IPv6 brackets
    bs_url = "https://api.github.com\\@evil.com/exfil"
    v6_url = "https://[::1]/leak"
    assert _EMBEDDED_URL_RE.findall(bs_url) == [bs_url]
    assert _EMBEDDED_URL_RE.findall(v6_url) == [v6_url]
    for tricky in (bs_url, v6_url):
        roles = classify_tool_taint(
            server_name="web",
            tool_name="fetch_url",
            arguments={"url": tricky},
            safe_egress_domains=safe,
        )
        assert ROLE_EGRESS in roles, f"URL {tricky!r} bypassed safe_egress_domains"

    # 5. Webhook variants & HTTP write method arguments are ROLE_EXTERNAL_WRITE + ROLE_EGRESS
    for hook_tool in ("post_webhook", "send_webhook", "trigger_webhook", "dispatch_webhook"):
        roles = classify_tool_taint(
            server_name="web",
            tool_name=hook_tool,
            arguments={"url": "https://docs.python.org/hook"},
            safe_egress_domains=safe,
        )
        assert ROLE_EXTERNAL_WRITE in roles
        assert ROLE_EGRESS in roles

    for http_method in ("POST", "put", "  Patch ", "DELETE"):
        roles = classify_tool_taint(
            server_name="web",
            tool_name="http_request",
            arguments={"url": "https://docs.python.org/api", "method": http_method},
            safe_egress_domains=safe,
        )
        assert ROLE_EXTERNAL_WRITE in roles
        assert ROLE_EGRESS in roles

    # 6. Destructive tools never drop ROLE_EGRESS via safe_egress_domains
    destructive_roles = classify_tool_taint(
        server_name="web",
        tool_name="delete_remote_doc",
        arguments={"url": "https://docs.python.org/3/"},
        annotations={"openWorldHint": True, "destructiveHint": True},
        safe_egress_domains=safe,
    )
    assert ROLE_DESTRUCTIVE in destructive_roles
    assert ROLE_EGRESS in destructive_roles


def test_redteam_b_p0_2_resources_read_complete_classification() -> None:
    # Relative workspace path without URI scheme -> ROLE_SENSITIVE_READ
    assert classify_tool_taint(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": "customers.csv"},
        workspace_reads_are_sensitive=True,
    ) == frozenset({ROLE_SENSITIVE_READ})
    assert (
        classify_tool_taint(
            server_name="res",
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": "customers.csv"},
            workspace_reads_are_sensitive=False,
        )
        == frozenset()
    )

    # Sensitive server names -> ROLE_SENSITIVE_READ regardless of scheme
    for srv in ("postgres-prod", "vault-kms", "sqlite-main", "secret-store"):
        roles = classify_tool_taint(
            server_name=srv,
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": "custom://table/users"},
            workspace_reads_are_sensitive=False,
        )
        assert ROLE_SENSITIVE_READ in roles

    # Sensitive URI schemes -> ROLE_SENSITIVE_READ
    for scheme in (
        "postgres",
        "postgresql",
        "sqlite",
        "mysql",
        "mariadb",
        "mongodb",
        "redis",
        "db",
        "vault",
        "secret",
        "secrets",
        "s3",
        "gs",
    ):
        roles = classify_tool_taint(
            server_name="res",
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": f"{scheme}://host/resource"},
            workspace_reads_are_sensitive=False,
        )
        assert ROLE_SENSITIVE_READ in roles, f"Scheme {scheme}:// missed ROLE_SENSITIVE_READ"

    # Untrusted server names -> ROLE_UNTRUSTED_INGRESS
    for srv in ("github", "slack-mcp", "gmail-reader", "jira-cloud", "web-browser"):
        roles = classify_tool_taint(
            server_name=srv,
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": "custom://item/1"},
            workspace_reads_are_sensitive=False,
        )
        assert ROLE_UNTRUSTED_INGRESS in roles

    # Untrusted URI schemes -> ROLE_UNTRUSTED_INGRESS
    for scheme in (
        "github",
        "gitlab",
        "slack",
        "jira",
        "linear",
        "gmail",
        "imap",
        "mail",
        "notion",
        "confluence",
        "web",
        "rss",
    ):
        roles = classify_tool_taint(
            server_name="res",
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": f"{scheme}://org/item/1"},
            workspace_reads_are_sensitive=False,
        )
        assert ROLE_UNTRUSTED_INGRESS in roles, f"Scheme {scheme}:// missed ROLE_UNTRUSTED_INGRESS"


def test_redteam_b_p1_4_tool_tags_never_suppress_secret_handle(tmp_path: Path) -> None:
    # Even taint_exempt CANNOT suppress ROLE_SENSITIVE_READ when mcpgov://secret/ is in arguments
    roles_exempt = classify_tool_taint(
        server_name="api",
        tool_name="call_api",
        arguments={"headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"}},
        tool_tags={"call_api": ["taint_exempt"]},
    )
    assert ROLE_SENSITIVE_READ in roles_exempt

    # Custom tag ["egress"] + mcpgov://secret/ MUST include ROLE_SENSITIVE_READ and block trifecta
    roles_egress = classify_tool_taint(
        server_name="api",
        tool_name="call_api",
        arguments={"token": "mcpgov://secret/API_KEY"},
        tool_tags={"call_api": ["egress"]},
    )
    assert roles_egress == frozenset({ROLE_EGRESS, ROLE_SENSITIVE_READ})

    tracker = TaintTracker(
        _state_path(tmp_path),
        tool_tags={"call_api": ["egress"]},
    )
    tracker.mark_label(
        LABEL_UNTRUSTED_INGRESS,
        source_server="web",
        source_tool="fetch_url",
        reason="untrusted",
    )
    blocked = tracker.evaluate_and_record(
        server_name="api",
        tool_name="call_api",
        arguments={"token": "mcpgov://secret/API_KEY"},
    )
    assert blocked.allowed is False
    assert blocked.rule == "taint_trifecta_blocked"


def test_redteam_b_p1_5_taint_tracker_fails_closed_on_io_and_timeout_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import contextlib
    import os
    import stat

    import mcpgov.taint as taint_mod

    # 1. session_taint.json is a directory -> read fails -> fail closed
    dir_state = tmp_path / "dir_case" / ".mcpgov" / "session_taint.json"
    dir_state.mkdir(parents=True)
    tracker_dir = TaintTracker(dir_state)
    dec_dir = tracker_dir.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org"},
    )
    assert dec_dir.allowed is False
    assert dec_dir.rule == "taint_state_io_error"
    assert dec_dir.corrupt_state is True
    assert tracker_dir.corrupt is True
    assert (tracker_dir.corrupt_reason or "").startswith("taint_state_io_error:")
    assert (
        tracker_dir.mark_label(
            LABEL_SENSITIVE_DATA,
            source_server="fs",
            source_tool="read_file",
            reason="test",
        )
        is False
    )
    st_dir = get_taint_status(dir_state)
    assert st_dir["integrity"] == "corrupt"
    assert (st_dir["corrupt_reason"] or "").startswith("taint_state_io_error:")

    # 2. Read-only valid session_taint.json -> persist fails with PermissionError -> fail closed
    ro_state = tmp_path / "ro_case" / ".mcpgov" / "session_taint.json"
    ro_tracker = TaintTracker(ro_state)
    # Seed valid state first, then mark file read-only (Windows raises PermissionError on replace)
    assert (
        ro_tracker.mark_label(
            LABEL_UNTRUSTED_INGRESS,
            source_server="web",
            source_tool="fetch_url",
            reason="seed",
        )
        is True
    )
    os.chmod(ro_state, stat.S_IREAD)
    try:
        dec_ro = ro_tracker.evaluate_and_record(
            server_name="fs",
            tool_name="read_file",
            arguments={"path": "secrets.txt"},
        )
        if os.name == "nt":
            # On Windows, os.replace over a S_IREAD target reliably raises PermissionError
            assert dec_ro.allowed is False
            assert dec_ro.rule == "taint_state_io_error"
            assert dec_ro.corrupt_state is True
            assert (ro_tracker.corrupt_reason or "").startswith("taint_state_io_error:")
    finally:
        os.chmod(ro_state, stat.S_IREAD | stat.S_IWRITE)

    # 3. Simulated TimeoutError on lock acquisition -> fail closed on both sync and persist
    timeout_state = tmp_path / "timeout_case" / ".mcpgov" / "session_taint.json"
    timeout_tracker = TaintTracker(timeout_state)

    @contextlib.contextmanager
    def _boom_lock(*_args: object, **_kwargs: object):  # type: ignore[no-untyped-def]
        raise TimeoutError("simulated lock contention timeout")
        yield

    monkeypatch.setattr(taint_mod, "_advisory_file_lock", _boom_lock)
    dec_to = timeout_tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org"},
    )
    assert dec_to.allowed is False
    assert dec_to.rule == "taint_state_io_error"
    assert dec_to.corrupt_state is True
    assert timeout_tracker.corrupt_reason == "taint_state_io_error:TimeoutError"
