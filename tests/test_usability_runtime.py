"""Usability regressions for the runtime firewall (FP audit: P0-1/2/3, P1-1/2/3).

Each scenario reproduces a report item through the real `run_wrap` stdio path
where practical, plus focused unit checks of the shared detectors.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from mcpgov.wrap import (
    REDACTION_MARKER_KIND,
    URI_CREDENTIALS_MARKER,
    deny_hint,
    detect_outbound_secrets,
    load_policy_dict,
    redact_secrets_in_text,
    validate_path_jail,
)

# Synthetic, realistic-shaped values (not the documented public examples).
# Built by concatenation so repo secret scanners do not flag them.
_SYNTH_AWS_KEY = "AKIA" + "Q3EGRL5ZK7PX2M4N"
_SYNTH_OPENAI_KEY = "sk-proj-" + "Zq3vN8bLk2Rw7TxYp5HdF1sGmJc9AeUo4KiWnBt6Qy0aB"
_SYNTH_BEARER = "Authorization: Bearer " + "q7Wm2Lk9Rz4Xn8Tb3Vc6Yp1Hd5Jf0Gs"
_SYNTH_DB_URL = "postgres://svc_app:" + "Zx9Qw7Lp3Rt5Vb@prod-db.internal:5432/app"

# Documented public examples (AWS docs / jwt.io) and placeholders.
_AWS_DOC_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
_AWS_DOC_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
_JWT_IO_SAMPLE = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

MOCK_SERVER = Path(__file__).parent / "fixtures" / "mock_mcp_server.py"

WRAP_RUNNER_CODE = (
    "import sys; from pathlib import Path; "
    "from mcpgov.wrap import run_wrap; "
    "policy = Path(sys.argv[1]); srv = sys.argv[2]; ws = Path(sys.argv[3]); "
    "sep = sys.argv.index('--'); cmd = sys.argv[sep+1:]; "
    "raise SystemExit(run_wrap(policy, srv, cmd, workspace_root=ws))"
)

# Pure-stdlib dev server: real file reads/writes under the workspace (argv[1]).
_DEVSERVER_SRC = r"""
import json, os, sys
ROOT = sys.argv[1]
BRANCH_LOG = (
    "commit a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n"
    "Merge branch 'sk-feature-refactor-login-page-v2'\n"
    "On branch sk-feature-refactor-login-page-v2\n"
    "task-sk-12345678901234567890\n"
)
TOOLS = [
    {"name": n, "description": n, "inputSchema": {"type": "object"}}
    for n in ("read_file", "write_file", "echo", "git_log", "admin_reset")
]
def send(m):
    sys.stdout.write(json.dumps(m) + "\n"); sys.stdout.flush()
def text(t, err=False):
    return {"content": [{"type": "text", "text": t}], "isError": err}
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
              "capabilities": {"tools": {}}, "serverInfo": {"name": "dev", "version": "1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        p = msg.get("params") or {}
        name, a = p.get("name"), p.get("arguments") or {}
        if name == "read_file":
            with open(os.path.join(ROOT, a["path"]), encoding="utf-8", newline="") as f:
                res = text(f.read())
        elif name == "write_file":
            with open(os.path.join(ROOT, a["path"]), "w", encoding="utf-8", newline="") as f:
                f.write(a["content"])
            res = text("OK")
        elif name == "echo":
            res = text(str(a.get("text", "")))
        elif name == "git_log":
            res = text(BRANCH_LOG)
        else:
            res = text("done")
        send({"jsonrpc": "2.0", "id": mid, "result": res})
    else:
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
"""


class _Wrapped:
    """Drive a real `mcpgov.wrap.run_wrap` subprocess over OS stdio pipes."""

    def __init__(self, policy: Path, server: str, ws: Path, cmd: list[str]) -> None:
        self.policy, self.server, self.ws, self.cmd = policy, server, ws, cmd
        self.proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1

    def __enter__(self) -> _Wrapped:
        env = dict(os.environ)
        env.pop("MCPGOV_VAULT_KEY", None)
        env.pop("MCPGOV_VAULT_PASSPHRASE", None)
        argv = [sys.executable, "-c", WRAP_RUNNER_CODE, str(self.policy), self.server]
        self.proc = subprocess.Popen(
            [*argv, str(self.ws), "--", *self.cmd],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=str(self.ws),
        )
        self.rpc("initialize", {"capabilities": {}})
        return self

    def __exit__(self, *_: object) -> None:
        if self.proc is None:
            return
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        self.proc.stdin = None
        try:
            self.proc.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.communicate(timeout=2.0)

    def rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.proc is not None and self.proc.stdin and self.proc.stdout
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            assert line, "Unexpected EOF from wrapped subprocess"
            parsed = json.loads(line.decode("utf-8"))
            if parsed.get("id") == req_id:
                return dict(parsed)

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
        resp = self.rpc("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return True, str(resp["error"]["message"])
        res = resp["result"]
        return bool(res.get("isError")), str(res["content"][0]["text"])


def _setup_ws(
    tmp_path: Path,
    *,
    defaults: dict[str, Any] | None = None,
    server_extra: dict[str, Any] | None = None,
) -> tuple[Path, Path, list[str]]:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "docs").mkdir()
    server_py = tmp_path / "devserver.py"
    server_py.write_text(_DEVSERVER_SRC, encoding="utf-8")
    srv: dict[str, Any] = {
        "read_only": False,
        "deny_tools": ["admin_reset"],
        "arg_rules": {"*": {"path_jail": {"fields": ["path"], "allowed_roots": ["."]}}},
    }
    srv.update(server_extra or {})
    policy: dict[str, Any] = {
        "schema_version": "0.4.0",
        "workspace_root": ".",
        "lockfile": None,
        "audit_log": ".mcpgov/audit.jsonl",
        "taint": {"mode": "off"},
        "defaults": defaults or {},
        "servers": {"dev": srv},
    }
    policy_path = ws / "mcpgov.yaml"
    policy_path.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
    return ws, policy_path, [sys.executable, str(server_py), str(ws)]


def _write_bytes_exact(path: Path, content: str) -> None:
    path.write_bytes(content.encode("utf-8"))


def _read_exact(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


# ---------------------------------------------------------------------------
# P0-1: write-back of redaction markers is denied; file on disk unchanged
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("block_outbound", [True, False])
def test_p0_1_redacted_read_edit_write_denied_file_unchanged(
    tmp_path: Path, block_outbound: bool
) -> None:
    ws, policy, cmd = _setup_ws(tmp_path, defaults={"block_outbound_secrets": block_outbound})
    original = f"Rotate the deploy key id {_SYNTH_AWS_KEY} quarterly.\n"
    target = ws / "docs" / "aws.md"
    _write_bytes_exact(target, original)

    with _Wrapped(policy, "dev", ws, cmd) as sess:
        is_err, read_text = sess.call("read_file", {"path": "docs/aws.md"})
        assert not is_err
        assert _SYNTH_AWS_KEY not in read_text
        assert "[REDACTED:mcpgov:aws_access_key]" in read_text

        edited = read_text + "Added a line.\n"
        is_err, deny = sess.call("write_file", {"path": "docs/aws.md", "content": edited})
        assert is_err
        assert "outbound_secret_blocked" in deny
        assert "redaction placeholders from an earlier read" in deny
        assert "overwrite real file content" in deny
        assert "plaintext credential" not in deny
        assert _SYNTH_AWS_KEY not in deny

    assert _read_exact(target) == original


def test_p0_1_bearer_placeholders_round_trip_unchanged(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    original = (
        "Send `Authorization: Bearer <token>` with every request.\n"
        'curl -H "Authorization: Bearer $TOKEN" https://api.example.com/v1\n'
    )
    target = ws / "docs" / "API.md"
    _write_bytes_exact(target, original)

    with _Wrapped(policy, "dev", ws, cmd) as sess:
        is_err, read_text = sess.call("read_file", {"path": "docs/API.md"})
        assert not is_err
        assert read_text == original
        edited = read_text + "New line.\n"
        is_err, out = sess.call("write_file", {"path": "docs/API.md", "content": edited})
        assert not is_err, out

    assert _read_exact(target) == original + "New line.\n"


# ---------------------------------------------------------------------------
# P0-2: URI placeholder no longer self-matches; docker-compose round-trips
# ---------------------------------------------------------------------------


def test_p0_2_docker_compose_db_url_round_trip(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    compose = (
        "services:\n  app:\n    environment:\n"
        "      DATABASE_URL: postgres://postgres:postgres@db:5432/app\n"
    )
    target = ws / "docker-compose.yml"
    _write_bytes_exact(target, compose)
    prod_cfg = f"url = {_SYNTH_DB_URL}\n"
    prod_target = ws / "alembic.ini"
    _write_bytes_exact(prod_target, prod_cfg)

    with _Wrapped(policy, "dev", ws, cmd) as sess:
        is_err, read_text = sess.call("read_file", {"path": "docker-compose.yml"})
        assert not is_err
        assert read_text == compose
        edited = read_text + "      DEBUG: '1'\n"
        is_err, out = sess.call("write_file", {"path": "docker-compose.yml", "content": edited})
        assert not is_err, out

        # Real credentials are still redacted, and writing the redaction back is a
        # clear marker deny (not a "plaintext credential" blamed on the user).
        is_err, prod_read = sess.call("read_file", {"path": "alembic.ini"})
        assert not is_err
        assert "Zx9Qw7Lp3Rt5Vb" not in prod_read
        assert f"://{URI_CREDENTIALS_MARKER}@prod-db.internal" in prod_read
        is_err, deny = sess.call("write_file", {"path": "alembic.ini", "content": prod_read})
        assert is_err
        assert "redaction placeholders" in deny
        assert "uri_credentials" not in deny

    assert _read_exact(target) == compose + "      DEBUG: '1'\n"
    assert _read_exact(prod_target) == prod_cfg


def test_p0_2_uri_marker_does_not_self_match() -> None:
    redacted, kinds = redact_secrets_in_text(_SYNTH_DB_URL)
    assert kinds == ["uri_credentials"]
    again, kinds_again = redact_secrets_in_text(redacted)
    assert again == redacted and kinds_again == []
    assert detect_outbound_secrets({"c": redacted}) == [REDACTION_MARKER_KIND]


# ---------------------------------------------------------------------------
# P0-3: documented example values / placeholders pass both gates
# ---------------------------------------------------------------------------


_EXAMPLE_CONTENTS = (
    f"AWS_ACCESS_KEY_ID = '{_AWS_DOC_KEY}'\nAWS_SECRET_ACCESS_KEY = '{_AWS_DOC_SECRET}'\n",
    f"TOKEN = '{_JWT_IO_SAMPLE}'\n",
    "DATABASE_URL=postgres://user:password@localhost:5432/app\n",
    "DATABASE_URL=postgres://app:${DB_PASSWORD}@prod.example.com:5432/app\n",
    "REDIS_URL=redis://default:<password>@cache.example.com:6379\n",
    "MYSQL_URL=mysql://root:$MYSQL_PWD@mysql.example.com/app\n",
    "AMQP_URL=amqp://guest:s3cretDev@127.0.0.1:5672/\n",
    "DB=postgres://app:devpass123@db:5432/app\n",
    "AWS temp example ASIA" + "ZZZZZZZZZEXAMPLE in docs\n",
)


@pytest.mark.parametrize("content", _EXAMPLE_CONTENTS)
def test_p0_3_example_values_not_flagged_by_detectors(content: str) -> None:
    assert detect_outbound_secrets({"content": content}) == []
    redacted, kinds = redact_secrets_in_text(content)
    assert redacted == content and kinds == []


def test_p0_3_example_values_write_and_echo_e2e(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    with _Wrapped(policy, "dev", ws, cmd) as sess:
        for i, content in enumerate(_EXAMPLE_CONTENTS):
            is_err, out = sess.call("write_file", {"path": f"fixture_{i}.txt", "content": content})
            assert not is_err, (content, out)
            assert _read_exact(ws / f"fixture_{i}.txt") == content
            is_err, read_back = sess.call("read_file", {"path": f"fixture_{i}.txt"})
            assert not is_err and read_back == content
        is_err, echoed = sess.call("echo", {"text": f"key {_AWS_DOC_KEY}"})
        assert not is_err and echoed == f"key {_AWS_DOC_KEY}"


# ---------------------------------------------------------------------------
# P1-1: identifiers (branch names) are not redacted; real keys still are
# ---------------------------------------------------------------------------


def test_p1_1_branch_names_not_redacted_e2e(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    with _Wrapped(policy, "dev", ws, cmd) as sess:
        is_err, log = sess.call("git_log", {})
    assert not is_err
    assert "REDACTED" not in log
    assert "Merge branch 'sk-feature-refactor-login-page-v2'" in log
    assert "task-sk-12345678901234567890" in log


def test_real_synthetic_keys_still_blocked_and_redacted_e2e(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    leaks = {
        "aws_access_key": _SYNTH_AWS_KEY,
        "openai_key": _SYNTH_OPENAI_KEY,
        "bearer_token": _SYNTH_BEARER,
        "uri_credentials": _SYNTH_DB_URL,
    }
    with _Wrapped(policy, "dev", ws, cmd) as sess:
        for kind, value in leaks.items():
            is_err, deny = sess.call("write_file", {"path": "leak.txt", "content": value})
            assert is_err, kind
            assert "outbound_secret_blocked" in deny and kind in deny
            assert value not in deny
        assert not (ws / "leak.txt").exists()

        # Output redaction: closing quote after a real bearer token is preserved.
        _write_bytes_exact(
            ws / "out.txt",
            f'k={_SYNTH_AWS_KEY}\no={_SYNTH_OPENAI_KEY}\ncurl -H "{_SYNTH_BEARER}" x\n',
        )
        is_err, out = sess.call("read_file", {"path": "out.txt"})
    assert not is_err
    assert _SYNTH_AWS_KEY not in out and _SYNTH_OPENAI_KEY not in out
    assert "q7Wm2Lk9Rz4Xn8Tb3Vc6Yp1Hd5Jf0Gs" not in out
    assert 'curl -H "[REDACTED:mcpgov:bearer_token]" x' in out


# ---------------------------------------------------------------------------
# Per-server Gate 5B override
# ---------------------------------------------------------------------------


def test_per_server_block_outbound_secrets_override(tmp_path: Path) -> None:
    # Server opts out while defaults keep Gate 5B on.
    (tmp_path / "a").mkdir()
    ws, policy, cmd = _setup_ws(
        tmp_path / "a",
        defaults={"block_outbound_secrets": True},
        server_extra={"block_outbound_secrets": False},
    )
    assert load_policy_dict(policy)["servers"]["dev"]["block_outbound_secrets"] is False
    with _Wrapped(policy, "dev", ws, cmd) as sess:
        is_err, out = sess.call("write_file", {"path": "k.txt", "content": _SYNTH_AWS_KEY})
        assert not is_err, out
        # Corruption protection is not optional.
        is_err, deny = sess.call(
            "write_file", {"path": "k.txt", "content": "[REDACTED:mcpgov:aws_access_key]"}
        )
        assert is_err and "redaction placeholders" in deny
    assert _read_exact(ws / "k.txt") == _SYNTH_AWS_KEY

    # Server opts in while defaults turn Gate 5B off.
    (tmp_path / "b").mkdir()
    ws2, policy2, cmd2 = _setup_ws(
        tmp_path / "b",
        defaults={"block_outbound_secrets": False},
        server_extra={"block_outbound_secrets": True},
    )
    with _Wrapped(policy2, "dev", ws2, cmd2) as sess:
        is_err, deny = sess.call("write_file", {"path": "k.txt", "content": _SYNTH_AWS_KEY})
        assert is_err and "aws_access_key" in deny

    # Absent -> inherit (None in the normalized dict).
    (tmp_path / "c").mkdir()
    _, policy3, _ = _setup_ws(tmp_path / "c")
    assert load_policy_dict(policy3)["servers"]["dev"]["block_outbound_secrets"] is None


def test_per_server_block_outbound_secrets_rejects_non_bool(tmp_path: Path) -> None:
    p = tmp_path / "mcpgov.yaml"
    p.write_text(
        yaml.safe_dump({"servers": {"dev": {"block_outbound_secrets": "nope"}}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match=r"servers\.dev\.block_outbound_secrets"):
        load_policy_dict(p)


# ---------------------------------------------------------------------------
# P1-2: deny reasons name the mcpgov.yaml key
# ---------------------------------------------------------------------------


def test_p1_2_deny_hints_e2e(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    _write_bytes_exact(ws / ".env", "X=1\n")
    with _Wrapped(policy, "dev", ws, cmd) as sess:
        _, tool_deny = sess.call("admin_reset", {})
        _, jail_deny = sess.call("read_file", {"path": ".env"})
        _, secret_deny = sess.call("echo", {"text": _SYNTH_AWS_KEY})
    assert "(tool_access)" in tool_deny and "servers.dev.allow_tools" in tool_deny
    assert "(path_jail)" in jail_deny and "defaults.deny_globs" in jail_deny
    assert "mcpgov://secret/<NAME>" in secret_deny
    assert "servers.dev.block_outbound_secrets: false" in secret_deny

    ro_ws = tmp_path / "ro"
    ro_ws.mkdir()
    _, ro_policy, ro_cmd = _setup_ws(ro_ws, server_extra={"read_only": True})
    with _Wrapped(ro_policy, "dev", ro_ws / "ws", ro_cmd) as sess:
        is_err, ro_deny = sess.call("write_file", {"path": "x.txt", "content": "y"})
    assert is_err and "(read_only)" in ro_deny
    assert "servers.dev.read_only: false in mcpgov.yaml" in ro_deny


def test_p1_2_deny_hint_texts() -> None:
    assert "servers.web.arg_rules[...].url_allow_domains.allowed_domains" in deny_hint(
        "url_allow_domains", "Domain 'x.com' not in allowed_domains", "web"
    )
    # SSRF denies are not "add the host" situations.
    assert deny_hint("url_allow_domains", "SSRF blocked: non-public IP literal 10.0.0.1", "w") == ""
    taint = deny_hint("taint_trifecta_blocked", "Lethal Trifecta blocked", "web")
    assert "taint.safe_egress_domains" in taint
    assert "mcpgov taint reset" in taint and "agents are denied" in taint
    assert deny_hint("path_jail", "Path escapes allowed roots", "fs") == ""
    assert deny_hint("sql_read_only", "anything", "db") == ""


def test_p0_4_taint_trifecta_deny_names_safe_egress_domains(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "README.md").write_text("hello", encoding="utf-8")
    policy = ws / "mcpgov.yaml"
    url_rule = {"url_allow_domains": {"fields": ["url"], "allowed_domains": ["docs.example.com"]}}
    policy.write_text(
        yaml.safe_dump(
            {
                "schema_version": "0.4.0",
                "workspace_root": ".",
                "lockfile": None,
                "audit_log": ".mcpgov/audit.jsonl",
                "taint": {"mode": "enforce"},
                "servers": {
                    "web-fetch": {
                        "read_only": False,
                        "allow_tools": ["fetch_url", "post_webhook"],
                        "arg_rules": {"*": url_rule},
                    },
                    "local-fs": {
                        "read_only": False,
                        "allow_tools": ["read_file"],
                        "arg_rules": {
                            "*": {"path_jail": {"fields": ["path"], "allowed_roots": ["."]}}
                        },
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    web_cmd = [sys.executable, "-m", "mcpgov._demo_server", "--role", "web-fetch"]
    with (
        _Wrapped(policy, "web-fetch", ws, web_cmd) as web,
        _Wrapped(policy, "local-fs", ws, [sys.executable, str(MOCK_SERVER)]) as fs,
    ):
        assert not web.call("fetch_url", {"url": "https://docs.example.com/a"})[0]
        assert not fs.call("read_file", {"path": "README.md"})[0]
        is_err, deny = web.call(
            "post_webhook", {"url": "https://docs.example.com/b", "payload": "x"}
        )
    assert is_err and "taint_trifecta_blocked" in deny
    assert "taint.safe_egress_domains" in deny
    assert "from your own terminal (agents are denied this command)" in deny


# ---------------------------------------------------------------------------
# P1-3: committed .env templates are not jailed; real .env files are
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", [".env.example", ".env.sample", ".env.template", ".env.dist", ".ENV.Example"]
)
def test_p1_3_env_templates_allowed(tmp_path: Path, name: str) -> None:
    (tmp_path / "cfg").mkdir()
    for rel in (name, f"cfg/{name}"):
        (tmp_path / rel).write_text("X=\n", encoding="utf-8")
        ok, reason = validate_path_jail(rel, tmp_path)
        assert ok, (rel, reason)


@pytest.mark.parametrize(
    "name",
    [".env", ".env.local", ".env.production", ".env.example.local", ".env.example:stream"],
)
def test_p1_3_real_env_files_still_denied(tmp_path: Path, name: str) -> None:
    ok, _ = validate_path_jail(name, tmp_path)
    assert not ok, name


def test_p1_3_env_example_e2e(tmp_path: Path) -> None:
    ws, policy, cmd = _setup_ws(tmp_path)
    _write_bytes_exact(ws / ".env.example", "API_URL=\n")
    _write_bytes_exact(ws / ".env.local", "API_URL=https://x\n")
    with _Wrapped(policy, "dev", ws, cmd) as sess:
        is_err, out = sess.call("read_file", {"path": ".env.example"})
        assert not is_err and out == "API_URL=\n"
        is_err, out = sess.call(
            "write_file", {"path": ".env.example", "content": "API_URL=\nDEBUG=\n"}
        )
        assert not is_err, out
        is_err, deny = sess.call("read_file", {"path": ".env.local"})
        assert is_err and "deny_glob" in deny
    assert _read_exact(ws / ".env.example") == "API_URL=\nDEBUG=\n"
