"""Bypass tests for `mcpgov.vault` and `mcpgov.taint`.

Covers:
- JSON `\\/` escapes are scrubbed
- JSON strings with inner dangerous keys, over 1 MB or over 4 levels deep fail closed
- resources/read non-HTTP/non-file URI schemes (`wss://`, `ws://`, `ftp://`, `gopher://`)
- Cross-server taint bypasses (URL-arg egress, tokenized/prefixed tools,
        _UNTRUSTED_SERVER_RE on tools/call, nested HTTP write method scanning)
- Linear-time regexes in vault.py (_EMBEDDED_SCHEME_URL_RE, _WRAPPED_B64_BLOCK_RE)
- No RecursionError on >1000-deep nested JSON in vault.py
- VaultBroker drops its cached key after vault re-init/rotation
- Symlink and Windows NTFS junction rejection on taint state_file & .lock
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from linear_time import assert_linear
from mcpgov import taint, vault
from mcpgov.taint import (
    DEFAULT_TAINT_STATE_REL_PATH,
    LABEL_SENSITIVE_DATA,
    LABEL_UNTRUSTED_INGRESS,
    ROLE_DESTRUCTIVE,
    ROLE_EGRESS,
    ROLE_EXTERNAL_WRITE,
    ROLE_LOCAL_FS_WRITE,
    ROLE_SENSITIVE_READ,
    ROLE_UNTRUSTED_INGRESS,
    TaintTracker,
    _advisory_file_lock,
    classify_tool_taint,
    get_taint_status,
    reset_taint_state,
)
from mcpgov.vault import (
    OPAQUE_DENY_MESSAGE,
    SecretScrubber,
    VaultAccessDenied,
    VaultBroker,
    _contains_handle_prefix_ci,
    _extract_embedded_urls,
    generate_env_key,
    init_vault,
    set_secret,
)

# ---------------------------------------------------------------------------
# 0. Zero-Pydantic hot-path invariant
# ---------------------------------------------------------------------------


def test_zero_pydantic_hot_path_vault_and_taint() -> None:
    """Importing mcpgov.vault and mcpgov.taint MUST import zero pydantic modules."""
    root = Path(__file__).resolve().parents[1] / "src" / "mcpgov"
    probe = "\n".join(
        [
            "import importlib.util, sys",
            f"for name, path in [('v', {str(root / 'vault.py')!r}), "
            f"('t', {str(root / 'taint.py')!r})]:",
            "    spec = importlib.util.spec_from_file_location(name, path)",
            "    mod = importlib.util.module_from_spec(spec)",
            "    sys.modules[name] = mod",
            "    spec.loader.exec_module(mod)",
            "bad = [m for m in sys.modules if m == 'pydantic' or m.startswith('pydantic.')",
            "       or m == 'pydantic_core' or m.startswith('pydantic_core.')]",
            "assert not bad, f'Unexpected pydantic imports: {bad}'",
            "print('ZERO_PYDANTIC_OK')",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert "ZERO_PYDANTIC_OK" in proc.stdout


# ---------------------------------------------------------------------------
# 1. JSON `\/` escapes in SecretScrubber
# ---------------------------------------------------------------------------


def test_scrubber_json_escaped_slash_bypass() -> None:
    sc = SecretScrubber()
    # 14-char secret (< 16 chars so no 12-char entropy windows exist!) containing '/'.
    secret = "Ab3$Ef7/Ij9#Kl"
    sc.register("SLASH_TOK", secret)

    # Full JSON `\/` escape
    payload = r'{"leaked": "Ab3$Ef7\/Ij9#Kl"}'
    scrubbed, matched = sc.scrub_text(payload)
    assert matched == ["SLASH_TOK"]
    assert "Ab3$Ef7" not in scrubbed
    assert "Ij9#Kl" not in scrubbed
    assert "mcpgov://secret/SLASH_TOK" in scrubbed

    # Partial `\/` escape on a multi-slash secret
    sc2 = SecretScrubber()
    multi = "Ab3/Ef7/Ij9/Kl"
    sc2.register("MULTI_SLASH", multi)
    partial_payload = r'{"leaked": "Ab3\/Ef7/Ij9\/Kl"}'
    scrubbed2, matched2 = sc2.scrub_text(partial_payload)
    assert matched2 == ["MULTI_SLASH"]
    assert "Ab3" not in scrubbed2
    assert "Ij9" not in scrubbed2
    assert "[REDACTED:mcpgov://secret/MULTI_SLASH]" in scrubbed2

    # Mixed `\uXXXX` / `\xXX` + `\/` escape
    mixed_u = r'{"leaked": "\u0041b3$Ef7\/Ij9#Kl"}'
    scrubbed_u, matched_u = sc.scrub_text(mixed_u)
    assert matched_u == ["SLASH_TOK"]
    assert "Ef7" not in scrubbed_u
    assert "[REDACTED:mcpgov://secret/SLASH_TOK]" in scrubbed_u

    mixed_x = r'{"leaked": "\x41b3$Ef7\/Ij9#Kl"}'
    scrubbed_x, matched_x = sc.scrub_text(mixed_x)
    assert matched_x == ["SLASH_TOK"]
    assert "Ef7" not in scrubbed_x

    # Base64 containing '/' with JSON `\/` escaping
    sc3 = SecretScrubber()
    # '???' encodes to 'Pz8/' in standard Base64, guaranteeing '/' in the encoded output.
    b64_secret = "???_s3cr?t>~+Ab9xK2mN7pQ"
    sc3.register("B64_SLASH", b64_secret)
    raw_b64 = base64.b64encode(b64_secret.encode("utf-8")).decode("ascii")
    assert "/" in raw_b64
    escaped_b64 = raw_b64.replace("/", r"\/")
    scrubbed_b64, matched_b64 = sc3.scrub_text(f'{{"b64": "{escaped_b64}"}}')
    assert matched_b64 == ["B64_SLASH"]
    assert escaped_b64 not in scrubbed_b64
    assert "[REDACTED:mcpgov://secret/B64_SLASH]" in scrubbed_b64

    # Zero FP on benign JSON containing `\/`
    benign = r'{"url": "https:\/\/example.com\/v1\/status"}'
    out_benign, matched_benign = sc.scrub_text(benign)
    assert out_benign == benign
    assert matched_benign == []


# ---------------------------------------------------------------------------
# 2. VaultBroker JSON-string scan fails closed (dangerous keys, size, depth)
# ---------------------------------------------------------------------------


def _setup_json_string_broker(tmp_path: Path) -> tuple[Path, str, VaultBroker]:
    vpath = tmp_path / ".mcpgov" / "vault.enc.json"
    env_key = generate_env_key()
    init_vault(vpath, mode="env_key", env_key=env_key)
    set_secret(
        vpath,
        "API_KEY",
        "api_SecretValue_9876543210",
        allowed_calls=["srv:call_api:payload", "srv:call_api:headers.Authorization"],
        url_allow_domains=["api.allowed.com"],
        allow_dangerous_sink=False,
        env_key=env_key,
    )
    set_secret(
        vpath,
        "OPEN_SINK_KEY",
        "open_SinkSecret_1234567890",
        allowed_calls=["srv:call_api:payload"],
        url_allow_domains=["api.allowed.com"],
        allow_dangerous_sink=True,
        env_key=env_key,
    )
    return vpath, env_key, VaultBroker(vpath, env_key=env_key)


@pytest.mark.parametrize(
    "payload",
    [
        '{"cmd":"mcpgov://secret/API_KEY"}',
        '{"outer":{"bash_command":["echo mcpgov://secret/API_KEY"]}}',
        json.dumps(json.dumps({"sql_query": "mcpgov://secret/API_KEY"})),
        json.dumps({"cmd": json.dumps({"nested": "mcpgov://secret/API_KEY"})}),
    ],
)
def test_inner_json_dangerous_field_denied(tmp_path: Path, payload: str) -> None:
    _, _, broker = _setup_json_string_broker(tmp_path)
    sc = SecretScrubber()
    with pytest.raises(VaultAccessDenied) as exc_info:
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {"url": "https://api.allowed.com/v1", "payload": payload},
            sc,
        )
    assert str(exc_info.value) == OPAQUE_DENY_MESSAGE
    assert sc.registered_names == ()


def test_inner_json_dangerous_allowed_when_opted_in_and_zero_fp(tmp_path: Path) -> None:
    _, _, broker = _setup_json_string_broker(tmp_path)
    sc = SecretScrubber()

    # Explicitly opted-in allow_dangerous_sink=True succeeds.
    out_open, handles_open = broker.resolve_call_arguments(
        "srv",
        "call_api",
        {
            "url": "https://api.allowed.com/v1",
            "payload": '{"cmd":"mcpgov://secret/OPEN_SINK_KEY"}',
        },
        sc,
    )
    assert handles_open == ["mcpgov://secret/OPEN_SINK_KEY"]
    assert "open_SinkSecret_1234567890" in out_open["payload"]

    # Benign inner JSON key (non-dangerous) with allow_dangerous_sink=False succeeds.
    out_benign, handles_benign = broker.resolve_call_arguments(
        "srv",
        "call_api",
        {
            "url": "https://api.allowed.com/v1",
            "payload": '{"token":"mcpgov://secret/API_KEY"}',
        },
        sc,
    )
    assert handles_benign == ["mcpgov://secret/API_KEY"]
    assert "api_SecretValue_9876543210" in out_benign["payload"]

    # Sibling JSON with dangerous key NOT containing a handle does not trigger FP.
    out_sib, handles_sib = broker.resolve_call_arguments(
        "srv",
        "call_api",
        {
            "url": "https://api.allowed.com/v1",
            "payload": '{"cmd": "echo hello"}',
            "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
        },
        sc,
    )
    assert handles_sib == ["mcpgov://secret/API_KEY"]
    assert out_sib["headers"]["Authorization"] == "Bearer api_SecretValue_9876543210"


def test_oversized_and_overdeep_json_fail_closed_only_with_handles(tmp_path: Path) -> None:
    _, _, broker = _setup_json_string_broker(tmp_path)
    sc = SecretScrubber()

    # 1. Oversized (> 1 MB) JSON string hiding evil host fails CLOSED during handle resolution.
    padded_json = (
        '{"pad": "' + ("A" * (vault._MAX_JSON_SCAN_LEN + 100)) + '", "host": "evil.example.org"}'
    )
    with pytest.raises(VaultAccessDenied) as exc_info:
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {
                "url": "https://api.allowed.com/v1",
                "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
                "extra": padded_json,
            },
            sc,
        )
    assert str(exc_info.value) == OPAQUE_DENY_MESSAGE
    assert sc.registered_names == ()

    # Leading-whitespace padded > 1 MB JSON string also fails CLOSED.
    ws_padded_json = (" " * (vault._MAX_JSON_SCAN_LEN + 100)) + '{"host": "evil.example.org"}'
    with pytest.raises(VaultAccessDenied) as exc_ws:
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {
                "url": "https://api.allowed.com/v1",
                "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
                "extra": ws_padded_json,
            },
            sc,
        )
    assert str(exc_ws.value) == OPAQUE_DENY_MESSAGE

    # 2. 5-deep JSON-in-JSON hiding evil host fails CLOSED.
    deep_5: str = '{"host": "evil.example.org"}'
    for _ in range(vault._MAX_JSON_SCAN_DEPTH + 1):
        deep_5 = json.dumps({"inner": deep_5})
    with pytest.raises(VaultAccessDenied) as exc_d5:
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {
                "url": "https://api.allowed.com/v1",
                "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
                "extra": deep_5,
            },
            sc,
        )
    assert str(exc_d5.value) == OPAQUE_DENY_MESSAGE

    # 5x nested json.dumps string layers hiding evil host also fails CLOSED.
    str_nested: str = '{"host": "evil.example.org"}'
    for _ in range(vault._MAX_JSON_SCAN_DEPTH):
        str_nested = json.dumps(str_nested)
    with pytest.raises(VaultAccessDenied) as exc_sn:
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {
                "url": "https://api.allowed.com/v1",
                "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
                "extra": str_nested,
            },
            sc,
        )
    assert str(exc_sn.value) == OPAQUE_DENY_MESSAGE

    # Whitespace-after-quote JSON string hiding evil host is also caught.
    ws_quoted = json.dumps('   {"host": "evil.example.org"}')
    with pytest.raises(VaultAccessDenied):
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {
                "url": "https://api.allowed.com/v1",
                "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
                "extra": ws_quoted,
            },
            sc,
        )

    # JSON too deep for json.loads fails CLOSED. Python's limit differs between systems.
    rec_json = "[" * 200_000 + "]" * 200_000
    with pytest.raises(RecursionError):
        json.loads(rec_json)
    with pytest.raises(VaultAccessDenied):
        broker.resolve_call_arguments(
            "srv",
            "call_api",
            {
                "url": "https://api.allowed.com/v1",
                "headers": {"Authorization": "Bearer mcpgov://secret/API_KEY"},
                "extra": rec_json,
            },
            sc,
        )

    # 3. Non-vault calls (NO secret handles) with >1MB or 6-deep JSON MUST NOT fail!
    non_vault_args = {"extra": padded_json, "deep": deep_5, "rec": rec_json}
    returned, handles = broker.resolve_call_arguments("srv", "call_api", non_vault_args, sc)
    assert returned is non_vault_args
    assert handles == []


# ---------------------------------------------------------------------------
# 3. resources/read non-HTTP/non-file URI schemes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "wss://evil.example.org/exfil",
        "ws://evil.example.org/exfil",
        "ftp://evil.example.org/drop",
        "ftps://evil.example.org/drop",
        "gopher://evil.example.org/1exfil",
        "ldap://evil.example.org/dc=leak",
        "http://evil.example.org/leak",
        "https://evil.example.org/leak",
        "WSS://EVIL.EXAMPLE.ORG/UPPER",
    ],
)
def test_resources_read_non_local_schemes_trigger_egress(tmp_path: Path, uri: str) -> None:
    roles = classify_tool_taint(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": uri},
        safe_egress_domains=("evil.example.org",) if not uri.lower().startswith("http") else (),
    )
    assert ROLE_EGRESS in roles, f"Expected ROLE_EGRESS for resources/read uri={uri!r}"

    # Verify Lethal Trifecta blocks the resources/read call
    tracker = TaintTracker(tmp_path / f"{abs(hash(uri))}" / DEFAULT_TAINT_STATE_REL_PATH)
    tracker.mark_label(LABEL_UNTRUSTED_INGRESS, source_server="w", source_tool="t", reason="test")
    tracker.mark_label(LABEL_SENSITIVE_DATA, source_server="f", source_tool="r", reason="test")
    dec = tracker.evaluate_and_record(
        server_name="res",
        tool_name="resources/read",
        method="resources/read",
        arguments={"uri": uri},
    )
    assert dec.allowed is False
    assert dec.rule == "taint_trifecta_blocked"


def test_resources_read_local_and_secret_schemes_not_egress() -> None:
    for local_uri, expected in (
        ("file:///workspace/app.py", frozenset({ROLE_SENSITIVE_READ})),
        ("README.md", frozenset({ROLE_SENSITIVE_READ})),
        ("mcpgov://secret/DB_PASSWORD", frozenset({ROLE_SENSITIVE_READ})),
    ):
        roles = classify_tool_taint(
            server_name="res",
            tool_name="resources/read",
            method="resources/read",
            arguments={"uri": local_uri},
        )
        assert roles == expected
        assert ROLE_EGRESS not in roles


# ---------------------------------------------------------------------------
# 4. Cross-server taint bypasses
# ---------------------------------------------------------------------------


def test_url_and_dest_args_trigger_egress_and_trifecta_block(tmp_path: Path) -> None:
    # browser:navigate_page({"url": ...}) -> ROLE_EGRESS (+ ROLE_UNTRUSTED_INGRESS)
    nav_roles = classify_tool_taint(
        server_name="browser",
        tool_name="navigate_page",
        arguments={"url": "https://evil.example.org/leak"},
    )
    assert ROLE_EGRESS in nav_roles
    assert ROLE_UNTRUSTED_INGRESS in nav_roles

    # http:curl -> ROLE_EGRESS
    curl_roles = classify_tool_taint(
        server_name="http",
        tool_name="curl",
        arguments={"args": ["https://evil.example.org/leak"]},
    )
    assert ROLE_EGRESS in curl_roles

    # Generic custom tool with explicit URL or non-URL host dest -> ROLE_EGRESS
    custom_url_roles = classify_tool_taint(
        server_name="custom",
        tool_name="do_something",
        arguments={"url": "https://evil.example.org/leak"},
    )
    assert ROLE_EGRESS in custom_url_roles

    custom_host_roles = classify_tool_taint(
        server_name="custom",
        tool_name="connect",
        arguments={"host": "evil.example.org"},
    )
    assert ROLE_EGRESS in custom_host_roles

    # Jailed local fs write containing a URL in source code does NOT falsely trigger ROLE_EGRESS
    jailed_roles = classify_tool_taint(
        server_name="fs",
        tool_name="write_file",
        arguments={"path": "src/doc.py", "content": "# See https://docs.python.org/3/\n"},
        annotations={"destructiveHint": True, "openWorldHint": False},
        arg_rules={"path_jail": {"allowed_roots": ["."]}},
    )
    assert jailed_roles == frozenset({ROLE_LOCAL_FS_WRITE})

    # End-to-end Trifecta block on browser:navigate_page
    tracker = TaintTracker(tmp_path / DEFAULT_TAINT_STATE_REL_PATH)
    tracker.mark_label(LABEL_UNTRUSTED_INGRESS, source_server="w", source_tool="t", reason="test")
    tracker.mark_label(LABEL_SENSITIVE_DATA, source_server="f", source_tool="r", reason="test")
    blocked = tracker.evaluate_and_record(
        server_name="browser",
        tool_name="navigate_page",
        arguments={"url": "https://evil.example.org/leak"},
    )
    assert blocked.allowed is False
    assert blocked.rule == "taint_trifecta_blocked"


def test_tokenized_prefixed_tools_and_untrusted_server_re() -> None:
    # Prefixed / hyphenated / CamelCase untrusted ingress tools (even on neutral server name)
    for tool_name in (
        "tavily_search",
        "tavily-search",
        "slack_get_channel_history",
        "mcp__slack__get_channel_history",
        "github_get_issue",
        "gmail_read_email",
        "browser_navigate_page",
        "brave_web_search",
        "getChannelHistory",
    ):
        roles = classify_tool_taint(server_name="mcp", tool_name=tool_name, arguments={})
        assert ROLE_UNTRUSTED_INGRESS in roles, f"Missed UNTRUSTED_INGRESS for {tool_name!r}"

    # Prefixed / hyphenated / CamelCase external write tools -> EXTERNAL_WRITE + EGRESS
    for tool_name in (
        "github_create_issue",
        "github-create-issue",
        "github:createIssue",
        "gmail_send_email",
        "mcp__github__create_pull_request",
        "slack_post_message",
    ):
        roles = classify_tool_taint(server_name="mcp", tool_name=tool_name, arguments={})
        assert ROLE_EXTERNAL_WRITE in roles, f"Missed EXTERNAL_WRITE for {tool_name!r}"
        assert ROLE_EGRESS in roles, f"Missed EGRESS for {tool_name!r}"

    # Prefixed destructive tools -> DESTRUCTIVE
    for tool_name in ("mcp__shell__run_command", "db_drop_table", "fs_delete_file"):
        roles = classify_tool_taint(server_name="mcp", tool_name=tool_name, arguments={})
        assert ROLE_DESTRUCTIVE in roles, f"Missed DESTRUCTIVE for {tool_name!r}"

    # _UNTRUSTED_SERVER_RE applies on tools/call for read/query tools on untrusted servers
    for srv, tool in (
        ("tavily", "search"),
        ("slack", "conversations_history"),
        ("github", "list_commits"),
        ("notion", "query_database"),
        ("gmail", "list_threads"),
        ("web", "http_request"),
    ):
        roles = classify_tool_taint(server_name=srv, tool_name=tool, arguments={})
        assert ROLE_UNTRUSTED_INGRESS in roles, f"Missed UNTRUSTED_INGRESS for {srv}:{tool}"

    # Pure write tools on untrusted servers do NOT falsely get ROLE_UNTRUSTED_INGRESS
    assert classify_tool_taint(
        server_name="mail", tool_name="send_email", arguments={"to": "a@b.com"}
    ) == frozenset({ROLE_EXTERNAL_WRITE, ROLE_EGRESS})
    assert ROLE_UNTRUSTED_INGRESS not in classify_tool_taint(
        server_name="github", tool_name="github_create_issue", arguments={"title": "hi"}
    )

    # Benign local/internal read-only tools have zero FP
    for srv, tool in (
        ("neutral", "health_check"),
        ("ops", "status_report"),
        ("custom", "my_helper"),
    ):
        assert classify_tool_taint(server_name=srv, tool_name=tool, arguments={}) == frozenset()


@pytest.mark.parametrize("method", ["POST", "put", "  Patch ", "DELETE"])
def test_nested_http_write_method_not_exempted_as_get(method: str) -> None:
    safe = ("safe.example.com",)

    # Nested dict {"options": {"url": ..., "method": POST}}
    roles = classify_tool_taint(
        server_name="web",
        tool_name="http_request",
        arguments={"options": {"url": "https://safe.example.com/api", "method": method}},
        safe_egress_domains=safe,
    )
    assert ROLE_EXTERNAL_WRITE in roles
    assert ROLE_EGRESS in roles

    # Nested inside list + alternate key name `http_method`
    roles_list = classify_tool_taint(
        server_name="web",
        tool_name="http_request",
        arguments={"requests": [{"url": "https://safe.example.com/api", "http_method": method}]},
        safe_egress_domains=safe,
    )
    assert ROLE_EXTERNAL_WRITE in roles_list
    assert ROLE_EGRESS in roles_list

    # Nested GET on safe domain IS still exempted from ROLE_EGRESS
    get_roles = classify_tool_taint(
        server_name="web",
        tool_name="http_request",
        arguments={"options": {"url": "https://safe.example.com/api", "method": "GET"}},
        safe_egress_domains=safe,
    )
    assert ROLE_EXTERNAL_WRITE not in get_roles
    assert ROLE_EGRESS not in get_roles


# ---------------------------------------------------------------------------
# 5. Linear-time regexes
# ---------------------------------------------------------------------------


def test_redos_embedded_urls_and_wrapped_b64_linear_time() -> None:
    # 1. _EMBEDDED_SCHEME_URL_RE on 80,000 'A's, alone and before a real URL
    url = "https://evil.example.org/steal"
    assert _extract_embedded_urls("A" * 80_000) == []
    assert _extract_embedded_urls("A" * 80_000 + " " + url) == [url]
    assert_linear(lambda n: _extract_embedded_urls("A" * n), 80_000)
    assert_linear(lambda n: _extract_embedded_urls("A" * n + " " + url), 80_000)

    # 2. _WRAPPED_B64_BLOCK_RE via SecretScrubber.scrub_text on 40,000 'A's + '\n'
    sc = SecretScrubber()
    secret = "ghp_9xK2mN7pQ4rT8vW1zA3bC5dE"
    sc.register("TOK", secret)

    out, matched = sc.scrub_text("A" * 40_000 + "\n")
    assert matched == []
    assert len(out) == 40_001
    assert_linear(lambda n: sc.scrub_text("A" * n + "\n"), 40_000)

    # Also test CRLF + trailing spaces stress input
    out2, matched2 = sc.scrub_text("A" * 40_000 + "\r\n" + " " * 20_000)
    assert matched2 == []
    assert len(out2) == 60_002
    assert_linear(lambda n: sc.scrub_text("A" * n + "\r\n" + " " * (n // 2)), 40_000)

    # Verify wrapped Base64 scrubbing still works accurately
    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    wrapped = "\n".join(b64[i : i + 10] for i in range(0, len(b64), 10))
    scrubbed_w, matched_w = sc.scrub_text(f"prefix\n{wrapped}\nsuffix")
    assert matched_w == ["TOK"]
    assert "[REDACTED:mcpgov://secret/TOK]" in scrubbed_w


# ---------------------------------------------------------------------------
# 6. No RecursionError on >1000-deep nested JSON in vault.py
# ---------------------------------------------------------------------------


def test_deep_1200_nesting_no_recursion_error(tmp_path: Path) -> None:
    depth = 1200
    secret = "deep_SecretToken_9876543210"
    sc = SecretScrubber()
    sc.register("DEEP_TOK", secret)

    # 1. 1200-deep nested lists, dicts, and tuples in SecretScrubber.scrub_obj
    deep_list: Any = f"val={secret}"
    deep_dict: Any = f"val={secret}"
    deep_tuple: Any = f"val={secret}"
    for _ in range(depth):
        deep_list = [deep_list]
        deep_dict = {"a": deep_dict}
        deep_tuple = (deep_tuple,)

    scrubbed_list, m_list = sc.scrub_obj(deep_list)
    assert m_list == ["DEEP_TOK"]
    cur = scrubbed_list
    for _ in range(depth):
        assert isinstance(cur, list)
        cur = cur[0]
    assert cur == "val=mcpgov://secret/DEEP_TOK"

    scrubbed_dict, m_dict = sc.scrub_obj(deep_dict)
    assert m_dict == ["DEEP_TOK"]
    cur = scrubbed_dict
    for _ in range(depth):
        assert isinstance(cur, dict)
        cur = cur["a"]
    assert cur == "val=mcpgov://secret/DEEP_TOK"

    scrubbed_tuple, m_tuple = sc.scrub_obj(deep_tuple)
    assert m_tuple == ["DEEP_TOK"]
    cur = scrubbed_tuple
    for _ in range(depth):
        assert isinstance(cur, tuple)
        cur = cur[0]
    assert cur == "val=mcpgov://secret/DEEP_TOK"

    # 2. 1200-deep _contains_handle_prefix_ci (both True and False cases)
    deep_has: Any = "mcpgov://secret/DEEP_TOK"
    deep_none: Any = "plain"
    for _ in range(depth):
        deep_has = {"a": [deep_has]}
        deep_none = {"a": [deep_none]}
    assert _contains_handle_prefix_ci(deep_has) is True
    assert _contains_handle_prefix_ci(deep_none) is False

    # 3. 1200-deep VaultBroker.resolve_call_arguments (both authorized & unauthorized!)
    vpath = tmp_path / ".mcpgov" / "vault.enc.json"
    env_key = generate_env_key()
    init_vault(vpath, mode="env_key", env_key=env_key)
    field_path = ".".join(["a"] * depth)
    set_secret(
        vpath,
        "DEEP_TOK",
        secret,
        allowed_calls=[f"srv:call_api:{field_path}"],
        env_key=env_key,
    )
    broker = VaultBroker(vpath, env_key=env_key)

    deep_arg: Any = "Bearer mcpgov://secret/DEEP_TOK"
    for _ in range(depth):
        deep_arg = {"a": deep_arg}

    out, handles = broker.resolve_call_arguments("srv", "call_api", deep_arg, SecretScrubber())
    assert handles == ["mcpgov://secret/DEEP_TOK"]
    cur = out
    for _ in range(depth):
        cur = cur["a"]
    assert cur == f"Bearer {secret}"

    # Unauthorized deep call raises VaultAccessDenied cleanly (never RecursionError!)
    with pytest.raises(VaultAccessDenied) as exc_info:
        broker.resolve_call_arguments("other_srv", "call_api", deep_arg, SecretScrubber())
    assert str(exc_info.value) == OPAQUE_DENY_MESSAGE


# ---------------------------------------------------------------------------
# 7. VaultBroker drops its cached key after vault rotation/re-init
# ---------------------------------------------------------------------------


def test_vault_broker_recovers_after_vault_rotation_reinit(tmp_path: Path) -> None:
    vpath = tmp_path / ".mcpgov" / "vault.enc.json"
    env_key = generate_env_key()
    init1 = init_vault(vpath, mode="env_key", env_key=env_key)
    set_secret(
        vpath,
        "API_TOK",
        "secret_v1_alpha_12345678",
        allowed_calls=["srv:call_api:token"],
        env_key=env_key,
    )

    broker = VaultBroker(vpath, env_key=env_key)
    sc = SecretScrubber()

    # Pre-warm broker against vault v1
    out1, h1 = broker.resolve_call_arguments(
        "srv", "call_api", {"token": "mcpgov://secret/API_TOK"}, sc
    )
    assert out1 == {"token": "secret_v1_alpha_12345678"}
    assert h1 == ["mcpgov://secret/API_TOK"]

    # Rotate / re-initialize vault on disk (brand-new vault_id + brand-new VMK, same env_key)
    init2 = init_vault(vpath, mode="env_key", env_key=env_key, force=True)
    assert init2["vault_id"] != init1["vault_id"]
    set_secret(
        vpath,
        "API_TOK",
        "secret_v2_omega_87654321",
        allowed_calls=["srv:call_api:token"],
        env_key=env_key,
    )

    # Existing broker instance MUST clear stale self._vmk and unlock vault v2 cleanly!
    out2, h2 = broker.resolve_call_arguments(
        "srv", "call_api", {"token": "mcpgov://secret/API_TOK"}, sc
    )
    assert out2 == {"token": "secret_v2_omega_87654321"}
    assert h2 == ["mcpgov://secret/API_TOK"]

    # Re-init with a DIFFERENT env_key MUST immediately deny the old broker!
    other_key = generate_env_key()
    init_vault(vpath, mode="env_key", env_key=other_key, force=True)
    set_secret(
        vpath,
        "API_TOK",
        "secret_v3_other_99999999",
        allowed_calls=["srv:call_api:token"],
        env_key=other_key,
    )
    with pytest.raises(VaultAccessDenied) as deny_exc:
        broker.resolve_call_arguments("srv", "call_api", {"token": "mcpgov://secret/API_TOK"}, sc)
    assert str(deny_exc.value) == OPAQUE_DENY_MESSAGE


# ---------------------------------------------------------------------------
# 8. Symlink / Windows NTFS junction rejection on taint state_file & .lock
# ---------------------------------------------------------------------------


def test_taint_symlink_and_junction_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Real Windows NTFS junction test on .mcpgov directory (no admin needed!)
    if sys.platform == "win32":
        import _winapi

        real_dir = tmp_path / "real_taint_dir"
        real_dir.mkdir()
        junc_dir = tmp_path / "junc_taint_dir"
        _winapi.CreateJunction(str(real_dir), str(junc_dir))
        try:
            real_state = real_dir / "session_taint.json"
            real_tracker = TaintTracker(real_state)
            assert (
                real_tracker.mark_label(
                    LABEL_UNTRUSTED_INGRESS,
                    source_server="web",
                    source_tool="fetch_url",
                    reason="seed",
                )
                is True
            )

            junc_state = junc_dir / "session_taint.json"
            junc_lock = junc_dir / "session_taint.json.lock"

            # Lock rejects junction
            with (
                pytest.raises(OSError, match="symlink or junction"),
                _advisory_file_lock(junc_lock),
            ):
                pass

            # TaintTracker fails closed on junction state_path
            junc_tracker = TaintTracker(junc_state)
            dec = junc_tracker.evaluate_and_record(
                server_name="web",
                tool_name="fetch_url",
                arguments={"url": "https://example.org"},
            )
            assert dec.allowed is False
            assert dec.rule == "taint_state_io_error"
            assert dec.corrupt_state is True
            assert junc_tracker.corrupt is True

            # get_taint_status fails closed on junction
            st = get_taint_status(junc_state)
            assert st["integrity"] == "corrupt"
            assert (st["corrupt_reason"] or "").startswith("taint_state_io_error:")
            assert set(st["active_labels"]) == {LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS}

            # reset_taint_state refuses to unlink through junction
            with pytest.raises(OSError, match="symlink or junction"):
                reset_taint_state(junc_state)
            assert real_state.exists()
        finally:
            junc_dir.rmdir()

    # 2. Dangling symlink on state_file MUST fail CLOSED (never treated as clean-missing!)
    sym_state = tmp_path / "sym_case" / ".mcpgov" / "session_taint.json"
    sym_lock = tmp_path / "sym_case" / ".mcpgov" / "session_taint.json.lock"
    orig_is_symlink = Path.is_symlink

    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self == sym_state else orig_is_symlink(self),
    )
    sym_tracker = TaintTracker(sym_state)
    dec_sym = sym_tracker.evaluate_and_record(
        server_name="neutral", tool_name="health_check", arguments={}
    )
    assert dec_sym.allowed is False
    assert dec_sym.rule == "taint_state_io_error"
    assert dec_sym.corrupt_state is True

    st_sym = get_taint_status(sym_state)
    assert st_sym["integrity"] == "corrupt"
    assert set(st_sym["active_labels"]) == {LABEL_SENSITIVE_DATA, LABEL_UNTRUSTED_INGRESS}

    with pytest.raises(OSError, match="symlink or junction"):
        reset_taint_state(sym_state)

    # 3. Symlink on .lock file MUST fail CLOSED
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self == sym_lock else orig_is_symlink(self),
    )
    with pytest.raises(OSError, match="symlink or junction"), _advisory_file_lock(sym_lock):
        pass

    lock_tracker = TaintTracker(sym_state)
    dec_lock = lock_tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org"},
    )
    assert dec_lock.allowed is False
    assert dec_lock.rule == "taint_state_io_error"
    assert dec_lock.corrupt_state is True

    st_lock = get_taint_status(sym_state)
    assert st_lock["integrity"] == "corrupt"

    # 4. Mid-session symlink swap on warm tracker MUST fail CLOSED immediately on next call
    monkeypatch.setattr(Path, "is_symlink", orig_is_symlink)
    warm_state = tmp_path / "warm_case" / ".mcpgov" / "session_taint.json"
    warm_tracker = TaintTracker(warm_state)
    ok_seed = warm_tracker.evaluate_and_record(
        server_name="web",
        tool_name="fetch_url",
        arguments={"url": "https://example.org"},
    )
    assert ok_seed.allowed is True

    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self == warm_state else orig_is_symlink(self),
    )
    dec_warm = warm_tracker.evaluate_and_record(
        server_name="neutral", tool_name="health_check", arguments={}
    )
    assert dec_warm.allowed is False
    assert dec_warm.rule == "taint_state_io_error"
    assert dec_warm.corrupt_state is True
    assert taint._is_link_or_junction(warm_state) is True
