"""Blind-secret encrypted vault, stateless broker, and multi-encoding scrubber.

Pure Python 3.12 stdlib + ``cryptography`` only (zero Pydantic imports on the
``wrap.py`` hot path).

Cryptographic model:
- Envelope AEAD with a 32-byte random Vault Master Key (VMK) never written in
  plaintext to disk.
- Per-entry keys derived via HKDF-SHA256 bound to ``mcpgov.vault.v1.entry:<NAME>``
  and a 16-byte random salt.
- Entry AES-256-GCM AAD binds ``{"v": 1, "vault_id", "name", "scope"}`` so any
  tampering with secret name, vault identity, or scope fails deterministically
  with ``InvalidTag``.
- Three VMK unlock slots: ``env_key`` (``MCPGOV_VAULT_KEY``), ``passphrase``
  (scrypt + ``MCPGOV_VAULT_PASSPHRASE`` / explicit arg), and OS-local key
  protection (Windows DPAPI ``CryptProtectData`` / POSIX ``0o600`` keyfile).
"""

from __future__ import annotations

import base64
import collections
import contextlib
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

__all__ = [
    "DANGEROUS_SINK_RE",
    "DEFAULT_VAULT_REL_PATH",
    "ENV_KEY_PREFIX",
    "ENV_VAULT_KEY",
    "ENV_VAULT_PASSPHRASE",
    "MIN_SECRET_BYTES",
    "OPAQUE_DENY_MESSAGE",
    "SCRYPT_MAXMEM",
    "SCRYPT_N",
    "SCRYPT_P",
    "SCRYPT_R",
    "SECRET_HANDLE_RE",
    "SECRET_NAME_RE",
    "VAULT_VERSION",
    "SecretScrubber",
    "VaultAccessDenied",
    "VaultBroker",
    "VaultError",
    "VaultIntegrityError",
    "VaultLockedError",
    "add_key_slot",
    "canonical_json",
    "default_key_dir",
    "generate_env_key",
    "init_vault",
    "list_secrets",
    "normalize_scope",
    "parse_env_key",
    "remove_secret",
    "set_secret",
    "unlock_vault",
    "validate_secret_name",
    "verify_vault",
]

SECRET_HANDLE_RE: re.Pattern[str] = re.compile(r"mcpgov://secret/(?P<name>[A-Z][A-Z0-9_]{1,63})\b")
SECRET_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
DANGEROUS_SINK_RE: re.Pattern[str] = re.compile(
    r"^(bash|sh|zsh|cmd|powershell|pwsh|exec.*|run_command|shell.*|"
    r"write_file|edit_file|append_file|create_file|echo.*|eval.*)$",
    re.IGNORECASE,
)

OPAQUE_DENY_MESSAGE = "[mcpgov] Secret handle denied or unavailable for this server/tool."
MIN_SECRET_BYTES = 8
DEFAULT_VAULT_REL_PATH = ".mcpgov/vault.enc.json"
VAULT_VERSION = 1

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 67_108_864

ENV_VAULT_KEY = "MCPGOV_VAULT_KEY"
ENV_VAULT_PASSPHRASE = "MCPGOV_VAULT_PASSPHRASE"
ENV_KEY_PREFIX = "mcpgov-vk1-"

_VAULT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_URL_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_PCT_UPPER_RE = re.compile(r"%[0-9A-F]{2}")
_URL_KEY_FRAGMENTS: tuple[str, ...] = (
    "url",
    "uri",
    "endpoint",
    "host",
    "href",
    "domain",
    "origin",
    "target",
    "webhook",
    "callback",
    "redirect",
    "dest",
    "server",
    "address",
    "link",
)
_URL_KEY_TOKENS: frozenset[str] = frozenset(_URL_KEY_FRAGMENTS) | frozenset(
    {
        "hostname",
        "hostnames",
        "hosts",
        "uris",
        "origins",
        "targets",
        "destination",
        "destinations",
        "servers",
        "addresses",
        "addr",
        "addrs",
        "links",
    }
)
_URL_KEY_SUBSTRINGS: frozenset[str] = frozenset(
    {"url", "endpoint", "webhook", "href", "domain", "callback", "redirect", "hostname"}
)
_HOST_ONLY_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "host",
        "hosts",
        "hostname",
        "hostnames",
        "domain",
        "domains",
        "server",
        "servers",
        "address",
        "addresses",
        "addr",
        "addrs",
    }
)
_IDENT_TOKEN_RE: re.Pattern[str] = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+")
_DANGEROUS_TOOL_TOKENS: frozenset[str] = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
        "shell",
        "exec",
        "execute",
        "eval",
        "terminal",
        "python",
        "node",
        "nodejs",
        "echo",
        "print",
        "printf",
        "write",
        "edit",
        "append",
        "patch",
        "overwrite",
        "save",
        "sql",
        "sqlite",
        "postgres",
        "postgresql",
        "psql",
        "mysql",
    }
)
_DANGEROUS_TOOL_BIGRAMS: frozenset[tuple[str, str]] = frozenset(
    {
        ("run", "shell"),
        ("apply", "diff"),
        ("run", "command"),
        ("create", "file"),
        ("run", "code"),
        ("run", "script"),
    }
)
_DANGEROUS_FIELD_TOKENS: frozenset[str] = frozenset(
    {
        "bash",
        "shell",
        "cmd",
        "command",
        "script",
        "code",
        "eval",
        "stdin",
        "sql",
    }
)
_EMBEDDED_SCHEME_URL_RE: re.Pattern[str] = re.compile(
    r"""(?<![a-zA-Z0-9+.-])[0-9+.-]*+([a-zA-Z][a-zA-Z0-9+.-]*+://[^\s"'<>]++)"""
)
_EMBEDDED_PROTO_REL_URL_RE: re.Pattern[str] = re.compile(
    r"""(?<![A-Za-z0-9+.-:/])//[A-Za-z0-9._:@\[\]-]++(?:[/?#][^\s"'<>]*+)?"""
)
_HANDLE_PREFIX_LOWER = "mcpgov://secret/"
_AMBIGUOUS_KEY_CHARS: frozenset[str] = frozenset({".", "[", "]", ":"})
_MAX_JSON_SCAN_DEPTH = 4
_MAX_JSON_SCAN_LEN = 1_000_000
_ESC_RUN_RE: re.Pattern[str] = re.compile(
    r"(?:\\x[0-9A-Fa-f]{2})+|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\/"
)
_PCT_RUN_RE: re.Pattern[str] = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_PCT_HEX_RE: re.Pattern[str] = re.compile(r"%[0-9A-Fa-f]{2}")
_HTML_ENTITY_RE: re.Pattern[str] = re.compile(
    r"&(?:#[0-9]{1,10};?|#[xX][0-9A-Fa-f]{1,8};?|[A-Za-z][A-Za-z0-9]{1,31};)"
)
_WRAPPED_B64_BLOCK_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]++"
    r"(?:(?>\r\n|\r|\n|\\r\\n|\\n|\\r)[ \t]*+[A-Za-z0-9+/=_-]++)++"
)
_WRAPPED_B64_SEP_RE: re.Pattern[str] = re.compile(r"(?:\r\n|\r|\n|\\r\\n|\\n|\\r)[ \t]*")
_URL_SCHEMES_STRICT: frozenset[str] = frozenset({"https", "wss"})
_URL_SCHEMES_LOCALHOST: frozenset[str] = frozenset({"http", "ws"})
_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_SCOPE_KEYS: frozenset[str] = frozenset(
    {
        "allowed_env_servers",
        "allowed_calls",
        "url_allow_domains",
        "allow_in_url_query",
        "allow_dangerous_sink",
    }
)
_IDNA_DOTS = ("\u3002", "\uff0e", "\uff61")
_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_MIN_KERNEL_LEN = 8
_ENTROPY_WINDOW_LEN = 12
_ENTROPY_MIN_SECRET_LEN = 16
_ENTROPY_MIN_BITS = 3.3


class VaultError(Exception):
    """Base error for blind-secret vault operations."""


class VaultLockedError(VaultError):
    """Raised when no valid credential or key slot can unlock the vault."""


class VaultIntegrityError(VaultError):
    """Raised when vault JSON structure or cryptographic integrity is invalid."""


class VaultAccessDenied(VaultError):
    """Opaque authorization error raised by ``VaultBroker`` on any denial."""


def canonical_json(obj: Any) -> str:
    """Serialize ``obj`` to deterministic RFC-8785-style NFC-normalized JSON."""
    raw = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return unicodedata.normalize("NFC", raw)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str, *, expected_len: int | None = None) -> bytes:
    if not isinstance(text, str) or not text:
        raise VaultIntegrityError("Expected non-empty base64 string")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise VaultIntegrityError("Invalid base64 field in vault") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise VaultIntegrityError(f"Unexpected decoded length {len(raw)} (expected {expected_len})")
    return raw


def _normalize_idna_dots(host: str) -> str:
    out = host
    for dot in _IDNA_DOTS:
        if dot in out:
            out = out.replace(dot, ".")
    return out


def _normalize_domain(raw_domain: str) -> str:
    if not isinstance(raw_domain, str):
        raise ValueError("Domain must be a string")
    d = raw_domain.strip()
    if not d:
        raise ValueError("Domain must not be empty")
    if "*" in d:
        raise ValueError(f"Wildcards are forbidden in url_allow_domains: {raw_domain!r}")
    if (
        "://" in d
        or any(c in d for c in "/\\@?#% \t\r\n")
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in d)
    ):
        raise ValueError(f"Invalid domain syntax in url_allow_domains: {raw_domain!r}")

    if d.startswith("[") and d.endswith("]"):
        d = d[1:-1]

    d = _normalize_idna_dots(d)
    if d.endswith("."):
        d = d[:-1]
    if not d or d.startswith(".") or d.endswith(".") or ".." in d:
        raise ValueError(f"Invalid empty label in domain: {raw_domain!r}")

    if ":" in d:
        try:
            return str(ipaddress.IPv6Address(d)).lower()
        except ValueError as exc:
            raise ValueError(f"Invalid IPv6 domain in url_allow_domains: {raw_domain!r}") from exc

    try:
        ascii_host = d.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDNA domain in url_allow_domains: {raw_domain!r}") from exc
    if any(c in ascii_host for c in "/\\@?#%* \t\r\n"):
        raise ValueError(f"Forbidden character in normalized domain: {raw_domain!r}")
    return ascii_host


def _validate_host_string(raw_host: str) -> str | None:
    if not raw_host or "%" in raw_host:
        return None
    host_norm = _normalize_idna_dots(raw_host).strip()
    if host_norm.endswith("."):
        host_norm = host_norm[:-1]
    if not host_norm or host_norm.startswith(".") or host_norm.endswith(".") or ".." in host_norm:
        return None
    if ":" in host_norm:
        try:
            return str(ipaddress.IPv6Address(host_norm)).lower()
        except ValueError:
            return None
    try:
        host = host_norm.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if any(c in host for c in "/\\@?# \t\r\n"):
        return None
    return host


def validate_secret_name(name: str) -> str:
    """Validate secret identifier against ``SECRET_NAME_RE``."""
    if not isinstance(name, str) or not SECRET_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid secret name {name!r}: must match {SECRET_NAME_RE.pattern!r}")
    return name


def _validate_secret_value(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Secret value must be a string")
    raw = value.encode("utf-8")
    if len(raw) < MIN_SECRET_BYTES:
        raise ValueError(f"Secret value must be at least {MIN_SECRET_BYTES} UTF-8 bytes")
    return raw


def _validate_string_list(items: Any, field_name: str) -> list[str]:
    if isinstance(items, (str, bytes)) or not isinstance(items, Iterable):
        raise ValueError(f"{field_name} must be an iterable of strings")
    result: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} elements must be strings")
        result.append(item)
    return result


def normalize_scope(scope: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate and canonicalize a secret scope dictionary.

    Wildcards (``*``) are strictly forbidden in ``allowed_env_servers``,
    ``allowed_calls``, and ``url_allow_domains``.
    """
    src: Mapping[str, Any] = scope if scope is not None else {}
    if not isinstance(src, Mapping):
        raise ValueError("scope must be a mapping")
    unknown = set(src.keys()) - _SCOPE_KEYS
    if unknown:
        raise ValueError(f"Unknown scope keys: {sorted(unknown)}")

    raw_env_servers = _validate_string_list(
        src.get("allowed_env_servers", ()), "allowed_env_servers"
    )
    env_servers: set[str] = set()
    for server in raw_env_servers:
        if (
            not server
            or server != server.strip()
            or "*" in server
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in server)
        ):
            raise ValueError(f"Invalid server name in allowed_env_servers: {server!r}")
        env_servers.add(server)

    raw_calls = _validate_string_list(src.get("allowed_calls", ()), "allowed_calls")
    calls: set[str] = set()
    for call in raw_calls:
        if (
            not call
            or call != call.strip()
            or "*" in call
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in call)
        ):
            raise ValueError(f"Invalid entry in allowed_calls: {call!r}")
        parts = call.split(":", 2)
        if len(parts) != 3 or not all(p and p == p.strip() for p in parts):
            raise ValueError(
                f"allowed_calls entry must have exact 'server:tool:field_path' form: {call!r}"
            )
        calls.add(call)

    raw_domains = _validate_string_list(src.get("url_allow_domains", ()), "url_allow_domains")
    domains = {_normalize_domain(d) for d in raw_domains}

    allow_in_url_query = src.get("allow_in_url_query", False)
    if not isinstance(allow_in_url_query, bool):
        raise ValueError("allow_in_url_query must be a bool")

    allow_dangerous_sink = src.get("allow_dangerous_sink", False)
    if not isinstance(allow_dangerous_sink, bool):
        raise ValueError("allow_dangerous_sink must be a bool")

    return {
        "allowed_env_servers": sorted(env_servers),
        "allowed_calls": sorted(calls),
        "url_allow_domains": sorted(domains),
        "allow_in_url_query": allow_in_url_query,
        "allow_dangerous_sink": allow_dangerous_sink,
    }


def generate_env_key() -> str:
    """Generate a new 256-bit ``MCPGOV_VAULT_KEY`` token (``mcpgov-vk1-...``)."""
    raw = os.urandom(32)
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"{ENV_KEY_PREFIX}{encoded}"


def parse_env_key(env_key: str) -> bytes:
    """Parse and validate a ``mcpgov-vk1-<urlsafe_b64_32B>`` key string."""
    if not isinstance(env_key, str) or not env_key.startswith(ENV_KEY_PREFIX):
        raise ValueError(f"env_key must start with {ENV_KEY_PREFIX!r}")
    token = env_key[len(ENV_KEY_PREFIX) :]
    if not token or not _URL_B64_TOKEN_RE.fullmatch(token):
        raise ValueError("Malformed base64url payload in env_key")
    padded = token + ("=" * (-len(token) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("Malformed base64url payload in env_key") from exc
    if len(raw) != 32:
        raise ValueError(f"env_key must decode to 32 bytes (got {len(raw)})")
    return raw


def default_key_dir() -> Path:
    """Return the default out-of-repo directory for OS-local vault keyfiles."""
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
        return base / "mcpgov" / "keys"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "mcpgov" / "keys"


def _validate_vault_id(vault_id: Any) -> str:
    if not isinstance(vault_id, str) or not _VAULT_ID_RE.fullmatch(vault_id):
        raise VaultIntegrityError("Invalid or missing vault_id")
    return vault_id


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and bool(is_junction()):
            return True
    except OSError:
        return False
    return False


def _reject_symlink_or_junction(
    path: Path,
    *,
    error_cls: type[VaultError] = VaultError,
) -> None:
    """Reject symlinks or NTFS junctions on ``path`` or any ancestor component."""
    base = path if path.is_absolute() else (Path.cwd() / path)
    candidates: list[Path] = []
    cur: Path | None = None
    for part in base.parts:
        cur = Path(part) if cur is None else (cur / part)
        candidates.append(cur)

    os_root_symlinks: frozenset[str] = (
        frozenset({"/var", "/tmp", "/etc"}) if sys.platform == "darwin" else frozenset()
    )
    for candidate in candidates:
        if str(candidate) in os_root_symlinks:
            continue
        if _is_link_or_junction(candidate):
            raise error_cls(f"Refusing symlink or junction in vault/key path: {candidate}")


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    _reject_symlink_or_junction(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if sys.platform != "win32":
            os.chmod(tmp_path, mode)
        _reject_symlink_or_junction(path)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _atomic_write_json(path: Path, doc: Mapping[str, Any]) -> None:
    encoded = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    _atomic_write_bytes(path, encoded, mode=0o600)


if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.c_void_p),
        ]

    def _win32_crypt_funcs() -> tuple[Any, Any, Any]:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        protect = crypt32.CryptProtectData
        protect.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_wchar_p,
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        protect.restype = wintypes.BOOL

        unprotect = crypt32.CryptUnprotectData
        unprotect.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            ctypes.POINTER(ctypes.c_wchar_p),
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        unprotect.restype = wintypes.BOOL

        local_free = kernel32.LocalFree
        local_free.argtypes = [ctypes.c_void_p]
        local_free.restype = ctypes.c_void_p

        return protect, unprotect, local_free

    def _dpapi_protect(plaintext: bytes, entropy: bytes) -> bytes:
        protect, _, local_free = _win32_crypt_funcs()
        in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        in_blob = _DATA_BLOB(len(plaintext), ctypes.cast(in_buf, ctypes.c_void_p).value)
        ent_blob = _DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.c_void_p).value)
        out_blob = _DATA_BLOB()

        ok = protect(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise VaultError(f"Windows DPAPI CryptProtectData failed (winerr={err})")
        try:
            if not out_blob.pbData or out_blob.cbData == 0:
                raise VaultError("Windows DPAPI CryptProtectData returned empty buffer")
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                local_free(out_blob.pbData)

    def _dpapi_unprotect(ciphertext: bytes, entropy: bytes) -> bytes:
        _, unprotect, local_free = _win32_crypt_funcs()
        in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        in_blob = _DATA_BLOB(len(ciphertext), ctypes.cast(in_buf, ctypes.c_void_p).value)
        ent_blob = _DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.c_void_p).value)
        out_blob = _DATA_BLOB()

        ok = unprotect(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise VaultLockedError(f"Windows DPAPI CryptUnprotectData failed (winerr={err})")
        try:
            if not out_blob.pbData or out_blob.cbData == 0:
                raise VaultLockedError("Windows DPAPI CryptUnprotectData returned empty buffer")
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                local_free(out_blob.pbData)
else:

    def _dpapi_protect(plaintext: bytes, entropy: bytes) -> bytes:
        raise VaultLockedError("Windows DPAPI is only available on Windows")

    def _dpapi_unprotect(ciphertext: bytes, entropy: bytes) -> bytes:
        raise VaultLockedError("Windows DPAPI is only available on Windows")


def _slot_aad(vault_id: str, slot_type: str) -> bytes:
    return canonical_json(
        {"v": VAULT_VERSION, "vault_id": vault_id, "slot_type": slot_type}
    ).encode("utf-8")


def _entry_key(vmk: bytes, name: str, entry_salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=entry_salt,
        info=b"mcpgov.vault.v1.entry:" + name.encode("utf-8"),
    ).derive(vmk)


def _entry_aad(vault_id: str, name: str, scope: Mapping[str, Any]) -> bytes:
    return canonical_json(
        {"v": VAULT_VERSION, "vault_id": vault_id, "name": name, "scope": scope}
    ).encode("utf-8")


def _derive_env_kek(raw_env_key: bytes, slot_salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=slot_salt,
        info=b"mcpgov.vault.v1.env_key",
    ).derive(raw_env_key)


def _derive_passphrase_kek(
    passphrase: str,
    slot_salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must be a non-empty string")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=slot_salt,
        n=n,
        r=r,
        p=p,
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )


def _wrap_vmk(vmk: bytes, kek: bytes, vault_id: str, slot_type: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    wrapped = AESGCM(kek).encrypt(nonce, vmk, _slot_aad(vault_id, slot_type))
    return nonce, wrapped


def _unwrap_vmk(
    slot: Mapping[str, Any],
    kek: bytes,
    vault_id: str,
    slot_type: str,
) -> bytes:
    nonce = _b64d(slot.get("nonce_b64", ""), expected_len=12)
    wrapped = _b64d(slot.get("wrapped_vmk_b64", ""))
    vmk = AESGCM(kek).decrypt(nonce, wrapped, _slot_aad(vault_id, slot_type))
    if len(vmk) != 32:
        raise VaultIntegrityError(f"Unwrapped VMK has invalid length {len(vmk)}")
    return vmk


def _create_env_key_slot(vmk: bytes, vault_id: str, env_key: str) -> dict[str, Any]:
    raw_key = parse_env_key(env_key)
    slot_salt = os.urandom(16)
    kek = _derive_env_kek(raw_key, slot_salt)
    nonce, wrapped = _wrap_vmk(vmk, kek, vault_id, "env_key")
    return {
        "slot_type": "env_key",
        "kdf": "hkdf-sha256",
        "salt_b64": _b64e(slot_salt),
        "nonce_b64": _b64e(nonce),
        "wrapped_vmk_b64": _b64e(wrapped),
        "created_at": _utc_now_iso(),
    }


def _create_passphrase_slot(vmk: bytes, vault_id: str, passphrase: str) -> dict[str, Any]:
    slot_salt = os.urandom(16)
    kek = _derive_passphrase_kek(passphrase, slot_salt)
    nonce, wrapped = _wrap_vmk(vmk, kek, vault_id, "passphrase")
    return {
        "slot_type": "passphrase",
        "kdf": "scrypt",
        "kdf_params": {
            "n": SCRYPT_N,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "dklen": 32,
        },
        "salt_b64": _b64e(slot_salt),
        "nonce_b64": _b64e(nonce),
        "wrapped_vmk_b64": _b64e(wrapped),
        "created_at": _utc_now_iso(),
    }


def _create_local_slot(
    vmk: bytes,
    vault_id: str,
    *,
    key_dir: Path | None = None,
) -> dict[str, Any]:
    resolved_dir = Path(key_dir) if key_dir is not None else default_key_dir()
    _reject_symlink_or_junction(resolved_dir)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(resolved_dir, 0o700)

    kek = os.urandom(32)
    if sys.platform == "win32":
        slot_type = "dpapi"
        entropy = b"mcpgov.vault.v1.dpapi:" + vault_id.encode("utf-8")
        protected = _dpapi_protect(kek, entropy)
        key_file = resolved_dir / f"{vault_id}.dpapi"
        _atomic_write_bytes(key_file, protected, mode=0o600)
        nonce, wrapped = _wrap_vmk(vmk, kek, vault_id, slot_type)
        return {
            "slot_type": slot_type,
            "kdf": "dpapi",
            "nonce_b64": _b64e(nonce),
            "wrapped_vmk_b64": _b64e(wrapped),
            "created_at": _utc_now_iso(),
        }

    slot_type = "local_keyfile"
    key_file = resolved_dir / f"{vault_id}.key"
    _atomic_write_bytes(key_file, kek, mode=0o600)
    nonce, wrapped = _wrap_vmk(vmk, kek, vault_id, slot_type)
    return {
        "slot_type": slot_type,
        "kdf": "raw-keyfile",
        "nonce_b64": _b64e(nonce),
        "wrapped_vmk_b64": _b64e(wrapped),
        "created_at": _utc_now_iso(),
    }


def _load_local_kek(vault_id: str, slot_type: str, *, key_dir: Path | None = None) -> bytes:
    resolved_dir = Path(key_dir) if key_dir is not None else default_key_dir()
    if slot_type == "dpapi":
        if sys.platform != "win32":
            raise VaultLockedError("DPAPI slot cannot be unlocked on non-Windows OS")
        key_file = resolved_dir / f"{vault_id}.dpapi"
        _reject_symlink_or_junction(key_file, error_cls=VaultLockedError)
        try:
            st = os.lstat(key_file)
        except OSError as exc:
            raise VaultLockedError(f"DPAPI key file not found for vault {vault_id}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise VaultLockedError("DPAPI key file must be a regular file (not symlink)")
        blob = key_file.read_bytes()
        entropy = b"mcpgov.vault.v1.dpapi:" + vault_id.encode("utf-8")
        kek = _dpapi_unprotect(blob, entropy)
        if len(kek) != 32:
            raise VaultIntegrityError("Unprotected DPAPI KEK has invalid length")
        return kek

    if slot_type == "local_keyfile":
        key_file = resolved_dir / f"{vault_id}.key"
        _reject_symlink_or_junction(key_file, error_cls=VaultLockedError)
        try:
            st = os.lstat(key_file)
        except OSError as exc:
            raise VaultLockedError(f"Local keyfile not found for vault {vault_id}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise VaultLockedError("Local keyfile must be a regular file (not symlink)")
        if sys.platform != "win32" and (st.st_mode & 0o077) != 0:
            raise VaultLockedError(
                f"Local keyfile permissions too permissive ({oct(stat.S_IMODE(st.st_mode))}); "
                "expected 0o600"
            )
        kek = key_file.read_bytes()
        if len(kek) != 32:
            raise VaultIntegrityError("Local keyfile KEK has invalid length")
        return kek

    raise VaultIntegrityError(f"Unsupported local slot_type {slot_type!r}")


def _load_vault_doc(vault_path: Path | str) -> dict[str, Any]:
    path = Path(vault_path)
    _reject_symlink_or_junction(path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VaultError(f"Unable to read vault file {path}: {exc}") from exc
    try:
        doc = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise VaultIntegrityError(f"Malformed vault JSON in {path}: {exc}") from exc

    if not isinstance(doc, dict):
        raise VaultIntegrityError("Vault root must be a JSON object")
    version = doc.get("version")
    if type(version) is not int or version != VAULT_VERSION:
        raise VaultIntegrityError(f"Unsupported vault version: {version!r}")
    _validate_vault_id(doc.get("vault_id"))
    if not isinstance(doc.get("key_slots"), list):
        raise VaultIntegrityError("Vault key_slots must be a list")
    if not isinstance(doc.get("entries"), dict):
        raise VaultIntegrityError("Vault entries must be an object")
    return doc


def _strict_int_param(params: Mapping[str, Any], key: str, default: int) -> int:
    if key not in params:
        return default
    val = params[key]
    if type(val) is not int:
        raise VaultIntegrityError(
            f"Invalid scrypt kdf_params[{key!r}]: expected int, got {type(val).__name__}"
        )
    return val


def _unlock_vmk_from_doc(
    doc: Mapping[str, Any],
    *,
    env_key: str | None = None,
    passphrase: str | None = None,
    key_dir: Path | None = None,
) -> bytes:
    vault_id = _validate_vault_id(doc.get("vault_id"))
    slots = [s for s in doc.get("key_slots", ()) if isinstance(s, Mapping)]

    eff_env_key = env_key if env_key is not None else os.environ.get(ENV_VAULT_KEY)
    eff_passphrase = passphrase if passphrase is not None else os.environ.get(ENV_VAULT_PASSPHRASE)

    explicit_env_only = env_key is not None and passphrase is None
    explicit_pass_only = passphrase is not None and env_key is None

    last_exc: Exception | None = None

    # 1. env_key slot (MCPGOV_VAULT_KEY / explicit env_key)
    env_slots = [s for s in slots if s.get("slot_type") == "env_key"]
    if eff_env_key and not explicit_pass_only:
        if env_slots:
            try:
                raw_env = parse_env_key(eff_env_key)
            except ValueError as exc:
                raise VaultLockedError(f"Invalid env_key format: {exc}") from exc
            for slot in env_slots:
                try:
                    slot_salt = _b64d(slot.get("salt_b64", ""), expected_len=16)
                    kek = _derive_env_kek(raw_env, slot_salt)
                    return _unwrap_vmk(slot, kek, vault_id, "env_key")
                except (InvalidTag, VaultIntegrityError) as exc:
                    last_exc = exc
            raise VaultLockedError("Failed to unlock vault with env_key slot") from last_exc
        if explicit_env_only:
            raise VaultLockedError("Vault does not contain an env_key slot")

    # 2. passphrase slot (MCPGOV_VAULT_PASSPHRASE / explicit passphrase)
    pass_slots = [s for s in slots if s.get("slot_type") == "passphrase"]
    if eff_passphrase and not explicit_env_only:
        if pass_slots:
            for slot in pass_slots:
                n_val = SCRYPT_N
                r_val = SCRYPT_R
                p_val = SCRYPT_P
                if "kdf_params" in slot:
                    params = slot["kdf_params"]
                    if not isinstance(params, Mapping):
                        raise VaultIntegrityError(
                            "Invalid scrypt kdf_params in vault slot: expected object"
                        )
                    n_val = _strict_int_param(params, "n", SCRYPT_N)
                    r_val = _strict_int_param(params, "r", SCRYPT_R)
                    p_val = _strict_int_param(params, "p", SCRYPT_P)
                    if "dklen" in params:
                        dklen_val = _strict_int_param(params, "dklen", 32)
                        if dklen_val != 32:
                            raise VaultIntegrityError("Invalid scrypt dklen in vault slot")
                if (
                    n_val < 16384
                    or n_val > 131072
                    or (n_val & (n_val - 1)) != 0
                    or r_val < 1
                    or r_val > 16
                    or p_val < 1
                    or p_val > 4
                ):
                    raise VaultIntegrityError("Out-of-bounds scrypt parameters in vault slot")
                try:
                    slot_salt = _b64d(slot.get("salt_b64", ""), expected_len=16)
                    kek = _derive_passphrase_kek(
                        eff_passphrase, slot_salt, n=n_val, r=r_val, p=p_val
                    )
                    return _unwrap_vmk(slot, kek, vault_id, "passphrase")
                except (InvalidTag, VaultIntegrityError, ValueError) as exc:
                    last_exc = exc
            raise VaultLockedError("Failed to unlock vault with passphrase slot") from last_exc
        if explicit_pass_only:
            raise VaultLockedError("Vault does not contain a passphrase slot")

    if explicit_env_only or explicit_pass_only:
        raise VaultLockedError("Provided unlock credential was empty or unsupported")

    # 3. dpapi / local_keyfile slot
    local_slot_type = "dpapi" if sys.platform == "win32" else "local_keyfile"
    local_slots = [s for s in slots if s.get("slot_type") == local_slot_type]
    if not local_slots and sys.platform != "win32":
        local_slots = [s for s in slots if s.get("slot_type") == "local_keyfile"]
    for slot in local_slots:
        st = str(slot.get("slot_type", ""))
        try:
            kek = _load_local_kek(vault_id, st, key_dir=key_dir)
            return _unwrap_vmk(slot, kek, vault_id, st)
        except (InvalidTag, VaultError) as exc:
            last_exc = exc

    if last_exc is not None:
        raise VaultLockedError(f"Failed to unlock vault: {last_exc}") from last_exc
    raise VaultLockedError("No usable key slot or credential available to unlock vault")


def _encrypt_entry(
    vmk: bytes,
    vault_id: str,
    name: str,
    plaintext: str,
    canonical_scope: Mapping[str, Any],
    *,
    created_at: str | None = None,
) -> dict[str, Any]:
    raw_secret = _validate_secret_value(plaintext)
    entry_salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _entry_key(vmk, name, entry_salt)
    aad = _entry_aad(vault_id, name, canonical_scope)
    ciphertext = AESGCM(key).encrypt(nonce, raw_secret, aad)
    now = _utc_now_iso()
    return {
        "scope": dict(canonical_scope),
        "entry_salt_b64": _b64e(entry_salt),
        "nonce_b64": _b64e(nonce),
        "ciphertext_b64": _b64e(ciphertext),
        "created_at": created_at or now,
        "updated_at": now,
    }


def _decrypt_entry(
    vmk: bytes,
    vault_id: str,
    name: str,
    entry: Mapping[str, Any],
) -> str:
    """Decrypt and AEAD-authenticate a vault entry.

    Raises ``cryptography.exceptions.InvalidTag`` deterministically if
    ``scope``, ``name``, ``vault_id``, ``nonce``, ``entry_salt``, or
    ``ciphertext`` was tampered with.
    """
    if not isinstance(entry, Mapping):
        raise VaultIntegrityError(f"Vault entry {name!r} must be a JSON object")
    raw_scope = entry.get("scope")
    if not isinstance(raw_scope, Mapping):
        raise VaultIntegrityError(f"Vault entry {name!r} is missing scope object")
    entry_salt = _b64d(entry.get("entry_salt_b64", ""), expected_len=16)
    nonce = _b64d(entry.get("nonce_b64", ""), expected_len=12)
    ciphertext = _b64d(entry.get("ciphertext_b64", ""))
    key = _entry_key(vmk, name, entry_salt)
    aad = _entry_aad(vault_id, name, raw_scope)
    # Authenticate BEFORE structural scope checks so any tampering of scope on
    # disk deterministically fails with InvalidTag.
    plaintext_bytes = AESGCM(key).decrypt(nonce, ciphertext, aad)
    normalize_scope(raw_scope)
    return plaintext_bytes.decode("utf-8")


def init_vault(
    vault_path: Path | str,
    *,
    mode: str = "auto",
    passphrase: str | None = None,
    env_key: str | None = None,
    key_dir: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Initialize a new encrypted blind-secret vault file.

    ``mode`` may be ``"auto"``, ``"local"``, ``"dpapi"``, ``"local_keyfile"``,
    ``"passphrase"``, or ``"env_key"``. In ``"auto"`` mode, an explicit
    ``env_key`` selects ``env_key``, an explicit ``passphrase`` selects
    ``passphrase``, otherwise the OS-local key slot (DPAPI on Windows,
    ``0o600`` keyfile on POSIX) is created.
    """
    path = Path(vault_path)
    _reject_symlink_or_junction(path)
    if (path.exists() or path.is_symlink()) and not force:
        raise FileExistsError(f"Vault already exists at {path}")

    resolved_mode = mode.lower()
    if resolved_mode == "auto":
        if env_key is not None:
            resolved_mode = "env_key"
        elif passphrase is not None:
            resolved_mode = "passphrase"
        else:
            resolved_mode = "local"

    vault_id = secrets.token_hex(16)
    vmk = os.urandom(32)
    now = _utc_now_iso()

    key_slots: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        "vault_path": str(path),
        "vault_id": vault_id,
        "version": VAULT_VERSION,
    }

    if resolved_mode == "env_key":
        actual_env_key = env_key or os.environ.get(ENV_VAULT_KEY) or generate_env_key()
        key_slots.append(_create_env_key_slot(vmk, vault_id, actual_env_key))
        result["env_key"] = actual_env_key
    elif resolved_mode == "passphrase":
        actual_pass = passphrase if passphrase is not None else os.environ.get(ENV_VAULT_PASSPHRASE)
        if not actual_pass:
            raise ValueError("passphrase mode requires a non-empty passphrase")
        key_slots.append(_create_passphrase_slot(vmk, vault_id, actual_pass))
    elif resolved_mode in {"local", "dpapi", "local_keyfile"}:
        if resolved_mode == "dpapi" and sys.platform != "win32":
            raise VaultError("dpapi mode is only supported on Windows")
        key_slots.append(_create_local_slot(vmk, vault_id, key_dir=key_dir))
    else:
        raise ValueError(f"Unsupported vault init mode: {mode!r}")

    doc: dict[str, Any] = {
        "version": VAULT_VERSION,
        "vault_id": vault_id,
        "created_at": now,
        "updated_at": now,
        "key_slots": key_slots,
        "entries": {},
    }
    _atomic_write_json(path, doc)
    result["slot_types"] = [s["slot_type"] for s in key_slots]
    return result


def add_key_slot(
    vault_path: Path | str,
    *,
    slot_type: str,
    new_passphrase: str | None = None,
    new_env_key: str | None = None,
    env_key: str | None = None,
    passphrase: str | None = None,
    key_dir: Path | None = None,
) -> dict[str, Any]:
    """Add an additional unlock slot to an existing vault."""
    path = Path(vault_path)
    doc = _load_vault_doc(path)
    vmk = _unlock_vmk_from_doc(doc, env_key=env_key, passphrase=passphrase, key_dir=key_dir)
    vault_id = _validate_vault_id(doc["vault_id"])

    st = slot_type.lower()
    out: dict[str, Any] = {"vault_id": vault_id}
    if st == "env_key":
        actual_key = new_env_key or generate_env_key()
        slot = _create_env_key_slot(vmk, vault_id, actual_key)
        out["env_key"] = actual_key
    elif st == "passphrase":
        if not new_passphrase:
            raise ValueError("new_passphrase is required for passphrase slot")
        slot = _create_passphrase_slot(vmk, vault_id, new_passphrase)
    elif st in {"local", "dpapi", "local_keyfile"}:
        if st == "dpapi" and sys.platform != "win32":
            raise VaultError("dpapi slot is only supported on Windows")
        slot = _create_local_slot(vmk, vault_id, key_dir=key_dir)
    else:
        raise ValueError(f"Unsupported slot_type: {slot_type!r}")

    doc["key_slots"].append(slot)
    doc["updated_at"] = _utc_now_iso()
    _atomic_write_json(path, doc)
    out["slot_type"] = slot["slot_type"]
    return out


def unlock_vault(
    vault_path: Path | str,
    *,
    env_key: str | None = None,
    passphrase: str | None = None,
    key_dir: Path | None = None,
) -> bytes:
    """Unlock ``vault_path`` and return the 32-byte VMK in memory.

    Unlock precedence:
    1. Explicit ``env_key`` / ``MCPGOV_VAULT_KEY``
    2. Explicit ``passphrase`` / ``MCPGOV_VAULT_PASSPHRASE``
    3. OS-local ``dpapi`` (Windows) / ``local_keyfile`` (POSIX ``0o600``)
    """
    doc = _load_vault_doc(vault_path)
    return _unlock_vmk_from_doc(doc, env_key=env_key, passphrase=passphrase, key_dir=key_dir)


def set_secret(
    vault_path: Path | str,
    name: str,
    value: str,
    *,
    scope: Mapping[str, Any] | None = None,
    allowed_env_servers: Sequence[str] = (),
    allowed_calls: Sequence[str] = (),
    url_allow_domains: Sequence[str] = (),
    allow_in_url_query: bool = False,
    allow_dangerous_sink: bool = False,
    env_key: str | None = None,
    passphrase: str | None = None,
    key_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store (or update) secret ``name`` with canonical scope AAD.

    Returns safe metadata only (never the plaintext secret).
    """
    validate_secret_name(name)
    _validate_secret_value(value)

    if scope is not None:
        canonical_scope = normalize_scope(scope)
    else:
        canonical_scope = normalize_scope(
            {
                "allowed_env_servers": allowed_env_servers,
                "allowed_calls": allowed_calls,
                "url_allow_domains": url_allow_domains,
                "allow_in_url_query": allow_in_url_query,
                "allow_dangerous_sink": allow_dangerous_sink,
            }
        )

    path = Path(vault_path)
    doc = _load_vault_doc(path)
    vmk = _unlock_vmk_from_doc(doc, env_key=env_key, passphrase=passphrase, key_dir=key_dir)
    vault_id = _validate_vault_id(doc["vault_id"])

    existing = doc["entries"].get(name)
    created_at = (
        existing["created_at"]
        if isinstance(existing, Mapping) and isinstance(existing.get("created_at"), str)
        else None
    )
    entry = _encrypt_entry(vmk, vault_id, name, value, canonical_scope, created_at=created_at)
    doc["entries"][name] = entry
    doc["updated_at"] = entry["updated_at"]
    _atomic_write_json(path, doc)

    return {
        "name": name,
        "scope": dict(canonical_scope),
        "created_at": entry["created_at"],
        "updated_at": entry["updated_at"],
    }


def list_secrets(vault_path: Path | str) -> list[dict[str, Any]]:
    """Return sorted metadata for all vault secrets (strictly zero plaintext)."""
    doc = _load_vault_doc(vault_path)
    entries = doc["entries"]
    out: list[dict[str, Any]] = []
    for name in sorted(entries.keys()):
        raw_entry = entries[name]
        if not isinstance(raw_entry, Mapping):
            raise VaultIntegrityError(f"Corrupt entry metadata for {name!r}")
        raw_scope = raw_entry.get("scope")
        scope_copy = dict(raw_scope) if isinstance(raw_scope, Mapping) else {}
        out.append(
            {
                "name": str(name),
                "scope": scope_copy,
                "created_at": str(raw_entry.get("created_at", "")),
                "updated_at": str(raw_entry.get("updated_at", "")),
            }
        )
    return out


def remove_secret(
    vault_path: Path | str,
    name: str,
    *,
    env_key: str | None = None,
    passphrase: str | None = None,
    key_dir: Path | None = None,
) -> bool:
    """Remove secret ``name`` after unlocking the vault. Returns True if removed."""
    validate_secret_name(name)
    path = Path(vault_path)
    doc = _load_vault_doc(path)
    _unlock_vmk_from_doc(doc, env_key=env_key, passphrase=passphrase, key_dir=key_dir)

    if name not in doc["entries"]:
        return False
    del doc["entries"][name]
    doc["updated_at"] = _utc_now_iso()
    _atomic_write_json(path, doc)
    return True


def verify_vault(
    vault_path: Path | str,
    *,
    env_key: str | None = None,
    passphrase: str | None = None,
    key_dir: Path | None = None,
) -> tuple[bool, int, list[str]]:
    """Verify AEAD integrity of every entry without returning any secret values.

    Returns ``(ok, verified_count, errors)``.
    """
    errors: list[str] = []
    try:
        doc = _load_vault_doc(vault_path)
    except VaultError as exc:
        return False, 0, [f"Vault load error: {exc}"]

    try:
        vmk = _unlock_vmk_from_doc(doc, env_key=env_key, passphrase=passphrase, key_dir=key_dir)
    except (VaultError, InvalidTag) as exc:
        cause = exc.__cause__
        cause_tag = f" ({type(cause).__name__})" if cause is not None else ""
        return False, 0, [f"Vault unlock failed: {type(exc).__name__}{cause_tag}: {exc}"]

    vault_id = _validate_vault_id(doc["vault_id"])
    verified = 0
    for name in sorted(doc["entries"].keys()):
        entry = doc["entries"][name]
        try:
            validate_secret_name(name)
            plaintext = _decrypt_entry(vmk, vault_id, name, entry)
            # Explicitly discard decrypted plaintext; never store or return it.
            del plaintext
            verified += 1
        except InvalidTag:
            errors.append(
                f"Entry {name!r}: InvalidTag (AEAD authentication failed; "
                "possible scope, name, vault_id, or ciphertext tampering)"
            )
        except Exception as exc:
            errors.append(f"Entry {name!r}: {type(exc).__name__}: {exc}")

    return len(errors) == 0, verified, errors


def _b64_phase_kernels(raw: bytes, *, urlsafe: bool) -> list[str]:
    """Compute exact full encodings and 3-phase Base64 kernels (pad in 0, 1, 2)."""
    encode_fn = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    kernels: list[str] = []

    full_padded = encode_fn(raw).decode("ascii")
    if len(full_padded) >= _MIN_KERNEL_LEN:
        kernels.append(full_padded)
    full_unpadded = full_padded.rstrip("=")
    if len(full_unpadded) >= _MIN_KERNEL_LEN and full_unpadded != full_padded:
        kernels.append(full_unpadded)

    for pad in (0, 1, 2):
        buf = (b"\x00" * pad) + raw
        enc = encode_fn(buf).decode("ascii")
        start = 0 if pad == 0 else pad + 1
        total = pad + len(raw)
        end = 4 * (total // 3) + (total % 3)
        kernel = enc[start:end]
        if len(kernel) >= _MIN_KERNEL_LEN:
            kernels.append(kernel)
    return kernels


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = collections.Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _decode_bytes_run_with_spans(
    raw: bytes,
    base_pos: int,
    unit_len: int,
) -> tuple[list[str], list[tuple[int, int]]]:
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b < 0x80:
            chars.append(chr(b))
            spans.append((base_pos + i * unit_len, base_pos + (i + 1) * unit_len))
            i += 1
            continue
        decoded_char: str | None = None
        seq_len = 1
        for candidate_len in (2, 3, 4):
            if i + candidate_len <= n:
                try:
                    ch = raw[i : i + candidate_len].decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if len(ch) == 1:
                    decoded_char = ch
                    seq_len = candidate_len
                    break
        if decoded_char is not None:
            chars.append(decoded_char)
            spans.append((base_pos + i * unit_len, base_pos + (i + seq_len) * unit_len))
            i += seq_len
        else:
            chars.append(chr(b))
            spans.append((base_pos + i * unit_len, base_pos + (i + 1) * unit_len))
            i += 1
    return chars, spans


def _decode_esc_shadow(text: str) -> str:
    def _sub(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok == "\\/":
            return "/"
        if tok.startswith("\\x"):
            raw = bytes.fromhex(tok.replace("\\x", ""))
            chars, _ = _decode_bytes_run_with_spans(raw, m.start(), 4)
            return "".join(chars)
        cp = int(tok[2:], 16)
        if 0 <= cp <= 0x10FFFF:
            return chr(cp)
        return tok

    return _ESC_RUN_RE.sub(_sub, text)


def _decode_esc_with_spans(text: str) -> tuple[str, list[tuple[int, int]], list[bool]]:
    out_chars: list[str] = []
    spans: list[tuple[int, int]] = []
    flags: list[bool] = []
    cursor = 0
    for m in _ESC_RUN_RE.finditer(text):
        start, end = m.span()
        if start > cursor:
            for idx in range(cursor, start):
                out_chars.append(text[idx])
                spans.append((idx, idx + 1))
                flags.append(False)
        tok = m.group(0)
        if tok == "\\/":
            out_chars.append("/")
            spans.append((start, end))
            flags.append(True)
        elif tok.startswith("\\x"):
            raw = bytes.fromhex(tok.replace("\\x", ""))
            d_chars, d_spans = _decode_bytes_run_with_spans(raw, start, 4)
            out_chars.extend(d_chars)
            spans.extend(d_spans)
            flags.extend([True] * len(d_chars))
        else:
            cp = int(tok[2:], 16)
            if 0 <= cp <= 0x10FFFF:
                out_chars.append(chr(cp))
                spans.append((start, end))
                flags.append(True)
            else:
                for idx in range(start, end):
                    out_chars.append(text[idx])
                    spans.append((idx, idx + 1))
                    flags.append(False)
        cursor = end
    if cursor < len(text):
        for idx in range(cursor, len(text)):
            out_chars.append(text[idx])
            spans.append((idx, idx + 1))
            flags.append(False)
    return "".join(out_chars), spans, flags


def _decode_pct_shadow(text: str, *, plus_as_space: bool = False) -> str:
    src = text.replace("+", " ") if plus_as_space else text

    def _sub(m: re.Match[str]) -> str:
        raw = bytes.fromhex(m.group(0).replace("%", ""))
        chars, _ = _decode_bytes_run_with_spans(raw, m.start(), 3)
        return "".join(chars)

    return _PCT_RUN_RE.sub(_sub, src)


def _decode_pct_with_spans(
    text: str, *, plus_as_space: bool = False
) -> tuple[str, list[tuple[int, int]], list[bool]]:
    out_chars: list[str] = []
    spans: list[tuple[int, int]] = []
    flags: list[bool] = []
    cursor = 0
    for m in _PCT_RUN_RE.finditer(text):
        start, end = m.span()
        if start > cursor:
            for idx in range(cursor, start):
                ch = text[idx]
                if plus_as_space and ch == "+":
                    out_chars.append(" ")
                    flags.append(True)
                else:
                    out_chars.append(ch)
                    flags.append(False)
                spans.append((idx, idx + 1))
        raw = bytes.fromhex(m.group(0).replace("%", ""))
        d_chars, d_spans = _decode_bytes_run_with_spans(raw, start, 3)
        out_chars.extend(d_chars)
        spans.extend(d_spans)
        flags.extend([True] * len(d_chars))
        cursor = end
    if cursor < len(text):
        for idx in range(cursor, len(text)):
            ch = text[idx]
            if plus_as_space and ch == "+":
                out_chars.append(" ")
                flags.append(True)
            else:
                out_chars.append(ch)
                flags.append(False)
            spans.append((idx, idx + 1))
    return "".join(out_chars), spans, flags


def _decode_html_shadow(text: str) -> str:
    return _HTML_ENTITY_RE.sub(lambda m: html.unescape(m.group(0)), text)


def _decode_html_with_spans(text: str) -> tuple[str, list[tuple[int, int]], list[bool]]:
    out_chars: list[str] = []
    spans: list[tuple[int, int]] = []
    flags: list[bool] = []
    cursor = 0
    for m in _HTML_ENTITY_RE.finditer(text):
        start, end = m.span()
        if start > cursor:
            for idx in range(cursor, start):
                out_chars.append(text[idx])
                spans.append((idx, idx + 1))
                flags.append(False)
        raw_ent = m.group(0)
        decoded_ent = html.unescape(raw_ent)
        if decoded_ent != raw_ent:
            for ch in decoded_ent:
                out_chars.append(ch)
                spans.append((start, end))
                flags.append(True)
        else:
            for idx in range(start, end):
                out_chars.append(text[idx])
                spans.append((idx, idx + 1))
                flags.append(False)
        cursor = end
    if cursor < len(text):
        for idx in range(cursor, len(text)):
            out_chars.append(text[idx])
            spans.append((idx, idx + 1))
            flags.append(False)
    return "".join(out_chars), spans, flags


class SecretScrubber:
    """Thread-safe multi-encoding reflection scrubber for blind vault secrets."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._registered: dict[str, str] = {}
        # Maps exact-case pattern -> (secret_name, replacement, is_exact_literal)
        self._exact_patterns: dict[str, tuple[str, str, bool]] = {}
        # Maps lowercase pattern -> (secret_name, replacement) for case-insensitive hex/%XX
        self._ci_patterns: dict[str, tuple[str, str]] = {}
        self._compiled: re.Pattern[str] | None = None
        self._exact_compiled: re.Pattern[str] | None = None
        self._has_space_secret: bool = False
        self._multiline_patterns: tuple[str, ...] = ()

    @property
    def registered_names(self) -> tuple[str, ...]:
        """Return currently registered secret names (never values)."""
        with self._lock:
            return tuple(self._registered.keys())

    def register(self, name: str, secret_value: str) -> None:
        """Register ``secret_value`` under ``name`` and precompile scrubbing patterns."""
        validate_secret_name(name)
        raw_bytes = _validate_secret_value(secret_value)

        with self._lock:
            if self._registered.get(name) == secret_value:
                return
            self._registered[name] = secret_value
            if " " in secret_value:
                self._has_space_secret = True
            self._add_patterns_locked(name, secret_value, raw_bytes)
            self._multiline_patterns = tuple(p for p in self._exact_patterns if "\n" in p)
            self._rebuild_regex_locked()

    def multiline_prefix_start(self, text: str) -> int | None:
        """Return where a trailing, incomplete multi-line secret starts in ``text``, if any."""
        with self._lock:
            patterns = self._multiline_patterns
        longest = 0
        for pattern in patterns:
            for size in range(min(len(pattern) - 1, len(text)), longest, -1):
                if pattern[size - 1] == text[-1] and text.endswith(pattern[:size]):
                    longest = size
                    break
        return len(text) - longest if longest else None

    def _add_exact_locked(
        self, pattern: str, name: str, replacement: str, *, is_exact: bool
    ) -> None:
        if not pattern:
            return
        if not is_exact and len(pattern) < _MIN_KERNEL_LEN:
            return
        existing = self._exact_patterns.get(pattern)
        if existing is not None:
            # Never let a weaker encoded/window rule overwrite an exact literal rule.
            if existing[2] and not is_exact:
                return
            if existing[2] == is_exact:
                return
        self._exact_patterns[pattern] = (name, replacement, is_exact)

    def _add_ci_locked(self, pattern_lower: str, name: str, replacement: str) -> None:
        if len(pattern_lower) < _MIN_KERNEL_LEN:
            return
        if pattern_lower in self._exact_patterns:
            return
        self._ci_patterns.setdefault(pattern_lower, (name, replacement))

    def _add_patterns_locked(self, name: str, secret_str: str, raw_bytes: bytes) -> None:
        handle_repl = f"mcpgov://secret/{name}"
        redacted_repl = f"[REDACTED:mcpgov://secret/{name}]"

        # 1. Exact literal and JSON-escaped variants -> mcpgov://secret/{name}
        self._add_exact_locked(secret_str, name, handle_repl, is_exact=True)
        if "\n" in secret_str:
            lf_only = secret_str.replace("\r\n", "\n")
            for newline_variant in (lf_only, lf_only.replace("\n", "\r\n")):
                self._add_exact_locked(newline_variant, name, handle_repl, is_exact=True)
        json_ascii = json.dumps(secret_str, ensure_ascii=True)[1:-1]
        if json_ascii != secret_str:
            self._add_exact_locked(json_ascii, name, handle_repl, is_exact=True)
        json_utf8 = json.dumps(secret_str, ensure_ascii=False)[1:-1]
        if json_utf8 != secret_str and json_utf8 != json_ascii:
            self._add_exact_locked(json_utf8, name, handle_repl, is_exact=True)
        if "/" in secret_str:
            for json_variant in (json_ascii, json_utf8):
                slash_escaped = json_variant.replace("/", "\\/")
                if slash_escaped != secret_str:
                    self._add_exact_locked(slash_escaped, name, handle_repl, is_exact=True)

        # 2. 3-phase Base64 and Base64URL kernels over UTF-8 bytes
        for kernel in _b64_phase_kernels(raw_bytes, urlsafe=False):
            self._add_exact_locked(kernel, name, redacted_repl, is_exact=False)
        for kernel in _b64_phase_kernels(raw_bytes, urlsafe=True):
            self._add_exact_locked(kernel, name, redacted_repl, is_exact=False)

        # 3. 3-phase UTF-16LE and UTF-16BE Base64 and Base64URL kernels
        utf16le_bytes = secret_str.encode("utf-16-le")
        for kernel in _b64_phase_kernels(utf16le_bytes, urlsafe=False):
            self._add_exact_locked(kernel, name, redacted_repl, is_exact=False)
        for kernel in _b64_phase_kernels(utf16le_bytes, urlsafe=True):
            self._add_exact_locked(kernel, name, redacted_repl, is_exact=False)

        utf16be_bytes = secret_str.encode("utf-16-be")
        for kernel in _b64_phase_kernels(utf16be_bytes, urlsafe=False):
            self._add_exact_locked(kernel, name, redacted_repl, is_exact=False)
        for kernel in _b64_phase_kernels(utf16be_bytes, urlsafe=True):
            self._add_exact_locked(kernel, name, redacted_repl, is_exact=False)

        # 4. URL-encoded variants (safe="", default safe="/", quote_plus, full %XX hex)
        seen_url_variants: set[str] = {secret_str}
        for variant_upper in (
            quote(secret_str, safe=""),
            quote(secret_str),
            quote_plus(secret_str),
        ):
            if variant_upper not in seen_url_variants:
                seen_url_variants.add(variant_upper)
                self._add_exact_locked(variant_upper, name, redacted_repl, is_exact=False)
                variant_lower = _PCT_UPPER_RE.sub(lambda m: m.group(0).lower(), variant_upper)
                if variant_lower not in seen_url_variants:
                    seen_url_variants.add(variant_lower)
                    self._add_exact_locked(variant_lower, name, redacted_repl, is_exact=False)

        full_pct_lower = "".join(f"%{b:02x}" for b in raw_bytes)
        self._add_ci_locked(full_pct_lower, name, redacted_repl)

        # 5. HTML-escaped variants (quote=True and quote=False)
        for html_quote in (True, False):
            escaped_html = html.escape(secret_str, quote=html_quote)
            if escaped_html != secret_str:
                self._add_exact_locked(escaped_html, name, redacted_repl, is_exact=False)

        # 6. Hex (UTF-8, UTF-16LE, UTF-16BE case-insensitive) and Reversed
        self._add_ci_locked(raw_bytes.hex(), name, redacted_repl)
        self._add_ci_locked(utf16le_bytes.hex(), name, redacted_repl)
        self._add_ci_locked(utf16be_bytes.hex(), name, redacted_repl)
        reversed_str = secret_str[::-1]
        if reversed_str != secret_str:
            self._add_exact_locked(reversed_str, name, redacted_repl, is_exact=False)

        # 7. High-entropy 12-char substring windows (prefix-after-4, middle, suffix)
        if len(secret_str) >= _ENTROPY_MIN_SECRET_LEN:
            mid_start = (len(secret_str) - _ENTROPY_WINDOW_LEN) // 2
            windows = (
                secret_str[4 : 4 + _ENTROPY_WINDOW_LEN],
                secret_str[mid_start : mid_start + _ENTROPY_WINDOW_LEN],
                secret_str[-_ENTROPY_WINDOW_LEN:],
            )
            for window in windows:
                if (
                    len(window) == _ENTROPY_WINDOW_LEN
                    and _shannon_entropy(window) >= _ENTROPY_MIN_BITS
                ):
                    self._add_exact_locked(window, name, redacted_repl, is_exact=False)

    def _rebuild_regex_locked(self) -> None:
        parts: list[tuple[int, int, str]] = []
        exact_parts: list[tuple[int, str]] = []
        for pat, (_, _, is_exact) in self._exact_patterns.items():
            esc = re.escape(pat)
            parts.append((-len(pat), 0 if is_exact else 1, esc))
            if is_exact:
                exact_parts.append((-len(pat), esc))
        for pat_lower in self._ci_patterns:
            parts.append((-len(pat_lower), 2, f"(?i:{re.escape(pat_lower)})"))

        if not parts:
            self._compiled = None
            self._exact_compiled = None
            return
        parts.sort(key=lambda item: (item[0], item[1]))
        self._compiled = re.compile("|".join(item[2] for item in parts))
        if exact_parts:
            exact_parts.sort(key=lambda item: item[0])
            self._exact_compiled = re.compile("|".join(item[1] for item in exact_parts))
        else:
            self._exact_compiled = None

    def _snapshot(
        self,
    ) -> tuple[
        re.Pattern[str] | None,
        re.Pattern[str] | None,
        dict[str, tuple[str, str, bool]],
        dict[str, tuple[str, str]],
        bool,
    ]:
        with self._lock:
            if self._compiled is None:
                return None, None, {}, {}, False
            return (
                self._compiled,
                self._exact_compiled,
                dict(self._exact_patterns),
                dict(self._ci_patterns),
                self._has_space_secret,
            )

    @staticmethod
    def _lookup_match_name(
        token: str,
        exact_map: Mapping[str, tuple[str, str, bool]],
        ci_map: Mapping[str, tuple[str, str]],
    ) -> tuple[str, str] | None:
        exact_hit = exact_map.get(token)
        if exact_hit is not None:
            return exact_hit[0], exact_hit[1]
        ci_hit = ci_map.get(token.lower())
        if ci_hit is not None:
            return ci_hit[0], ci_hit[1]
        return None

    def _apply_decoded_spans(
        self,
        current: str,
        decoded: str,
        orig_spans: Sequence[tuple[int, int]],
        decoded_flags: Sequence[bool],
        compiled: re.Pattern[str],
        exact_map: Mapping[str, tuple[str, str, bool]],
        ci_map: Mapping[str, tuple[str, str]],
        matched_out: list[str],
        matched_seen: set[str],
    ) -> str:
        ranges: list[tuple[int, int, str]] = []
        for m in compiled.finditer(decoded):
            d_start, d_end = m.span()
            if d_end <= d_start:
                continue
            if not any(decoded_flags[d_start:d_end]):
                continue
            hit = self._lookup_match_name(m.group(0), exact_map, ci_map)
            if hit is None:
                continue
            name, _ = hit
            orig_start = orig_spans[d_start][0]
            orig_end = orig_spans[d_end - 1][1]
            raw_slice = current[orig_start:orig_end]
            raw_exact = exact_map.get(raw_slice)
            repl = (
                raw_exact[1]
                if raw_exact is not None and raw_exact[2]
                else f"[REDACTED:mcpgov://secret/{name}]"
            )
            if name not in matched_seen:
                matched_seen.add(name)
                matched_out.append(name)
            if ranges and orig_start < ranges[-1][1]:
                prev_start, prev_end, prev_repl = ranges[-1]
                ranges[-1] = (prev_start, max(prev_end, orig_end), prev_repl)
            else:
                ranges.append((orig_start, orig_end, repl))

        if not ranges:
            return current
        out_parts: list[str] = []
        cursor = 0
        for r_start, r_end, repl in ranges:
            out_parts.append(current[cursor:r_start])
            out_parts.append(repl)
            cursor = r_end
        out_parts.append(current[cursor:])
        return "".join(out_parts)

    def _scrub_wrapped_b64_pass(
        self,
        current: str,
        compiled: re.Pattern[str],
        exact_map: Mapping[str, tuple[str, str, bool]],
        ci_map: Mapping[str, tuple[str, str]],
        matched_out: list[str],
        matched_seen: set[str],
    ) -> str:
        ranges: list[tuple[int, int, str]] = []
        for bm in _WRAPPED_B64_BLOCK_RE.finditer(current):
            b_start = bm.start()
            block = bm.group(0)
            compact = _WRAPPED_B64_SEP_RE.sub("", block)
            if len(compact) < _MIN_KERNEL_LEN or not compiled.search(compact):
                continue

            # Map compact char indices back to absolute indices in current.
            orig_spans: list[tuple[int, int]] = []
            sep_cursor = 0
            for sm in _WRAPPED_B64_SEP_RE.finditer(block):
                s_start, s_end = sm.span()
                for idx in range(sep_cursor, s_start):
                    orig_spans.append((b_start + idx, b_start + idx + 1))
                sep_cursor = s_end
            for idx in range(sep_cursor, len(block)):
                orig_spans.append((b_start + idx, b_start + idx + 1))

            for m in compiled.finditer(compact):
                d_start, d_end = m.span()
                if d_end <= d_start:
                    continue
                # Only redact here if the matched span actually crosses a line break.
                if not any(
                    orig_spans[k][0] > orig_spans[k - 1][1] for k in range(d_start + 1, d_end)
                ):
                    continue
                hit = self._lookup_match_name(m.group(0), exact_map, ci_map)
                if hit is None:
                    continue
                name, _ = hit
                orig_start = orig_spans[d_start][0]
                orig_end = orig_spans[d_end - 1][1]
                raw_slice = current[orig_start:orig_end]
                raw_exact = exact_map.get(raw_slice)
                repl = (
                    raw_exact[1]
                    if raw_exact is not None and raw_exact[2]
                    else f"[REDACTED:mcpgov://secret/{name}]"
                )
                if name not in matched_seen:
                    matched_seen.add(name)
                    matched_out.append(name)
                if ranges and orig_start < ranges[-1][1]:
                    prev_start, prev_end, prev_repl = ranges[-1]
                    ranges[-1] = (prev_start, max(prev_end, orig_end), prev_repl)
                else:
                    ranges.append((orig_start, orig_end, repl))

        if not ranges:
            return current
        out_parts: list[str] = []
        cursor = 0
        for r_start, r_end, repl in ranges:
            out_parts.append(current[cursor:r_start])
            out_parts.append(repl)
            cursor = r_end
        out_parts.append(current[cursor:])
        return "".join(out_parts)

    def _scrub_text_with_snapshot(
        self,
        text: str,
        compiled: re.Pattern[str],
        exact_compiled: re.Pattern[str] | None,
        exact_map: Mapping[str, tuple[str, str, bool]],
        ci_map: Mapping[str, tuple[str, str]],
        has_space_secret: bool,
        matched_out: list[str],
        matched_seen: set[str],
    ) -> str:
        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            hit = self._lookup_match_name(token, exact_map, ci_map)
            if hit is None:
                return token
            name, repl = hit
            if name not in matched_seen:
                matched_seen.add(name)
                matched_out.append(name)
            return repl

        has_esc = "\\u" in text or "\\x" in text or "\\U" in text or "\\/" in text
        has_pct = "%" in text or (has_space_secret and "+" in text)
        has_html = "&" in text
        has_wrap = "\n" in text or "\r" in text or "\\n" in text or "\\r" in text

        # Ultra-fast O(n) single-pass path when no decode-inspect triggers exist.
        if not (has_esc or has_pct or has_html or has_wrap):
            return compiled.sub(_replace, text)

        current = exact_compiled.sub(_replace, text) if exact_compiled is not None else text

        # Pass 1: \uXXXX / \xXX / \UXXXXXXXX / \/ escape decode-inspect pass.
        if "\\u" in current or "\\x" in current or "\\U" in current or "\\/" in current:
            shadow = _decode_esc_shadow(current)
            if shadow != current and compiled.search(shadow):
                dec, spans, flags = _decode_esc_with_spans(current)
                current = self._apply_decoded_spans(
                    current,
                    dec,
                    spans,
                    flags,
                    compiled,
                    exact_map,
                    ci_map,
                    matched_out,
                    matched_seen,
                )

        # Pass 2: Partial %XX URL-encoding pass (plus bounded depth-2 for %25XX).
        if ("%" in current and _PCT_HEX_RE.search(current)) or (
            has_space_secret and "+" in current
        ):
            plus_modes = (False, True) if (has_space_secret and "+" in current) else (False,)
            for plus_mode in plus_modes:
                if not plus_mode and not _PCT_HEX_RE.search(current):
                    continue
                shadow = _decode_pct_shadow(current, plus_as_space=plus_mode)
                if shadow != current and compiled.search(shadow):
                    dec, spans, flags = _decode_pct_with_spans(current, plus_as_space=plus_mode)
                    current = self._apply_decoded_spans(
                        current,
                        dec,
                        spans,
                        flags,
                        compiled,
                        exact_map,
                        ci_map,
                        matched_out,
                        matched_seen,
                    )
                elif not plus_mode and "%25" in current.lower() and _PCT_HEX_RE.search(shadow):
                    shadow2 = _decode_pct_shadow(shadow, plus_as_space=False)
                    if shadow2 != shadow and compiled.search(shadow2):
                        dec1, spans1, flags1 = _decode_pct_with_spans(current, plus_as_space=False)
                        dec2, spans2, flags2 = _decode_pct_with_spans(dec1, plus_as_space=False)
                        composed_spans = [(spans1[s][0], spans1[e - 1][1]) for (s, e) in spans2]
                        composed_flags = [
                            f2 or any(flags1[s:e])
                            for f2, (s, e) in zip(flags2, spans2, strict=True)
                        ]
                        current = self._apply_decoded_spans(
                            current,
                            dec2,
                            composed_spans,
                            composed_flags,
                            compiled,
                            exact_map,
                            ci_map,
                            matched_out,
                            matched_seen,
                        )

        # Pass 3: HTML entity decode-inspect pass.
        if "&" in current and ("&#" in current or ";" in current):
            shadow = _decode_html_shadow(current)
            if shadow != current and compiled.search(shadow):
                dec, spans, flags = _decode_html_with_spans(current)
                current = self._apply_decoded_spans(
                    current,
                    dec,
                    spans,
                    flags,
                    compiled,
                    exact_map,
                    ci_map,
                    matched_out,
                    matched_seen,
                )

        # Pass 4: MIME / line-wrapped Base64 (and wrapped encoded runs) pass.
        if "\n" in current or "\r" in current or "\\n" in current or "\\r" in current:
            current = self._scrub_wrapped_b64_pass(
                current, compiled, exact_map, ci_map, matched_out, matched_seen
            )

        return compiled.sub(_replace, current)

    def scrub_text(self, text: str) -> tuple[str, list[str]]:
        """Scrub all registered secrets and encoded variants from ``text``."""
        if not text:
            return text, []
        compiled, exact_compiled, exact_map, ci_map, has_space = self._snapshot()
        if compiled is None:
            return text, []
        matched: list[str] = []
        seen: set[str] = set()
        scrubbed = self._scrub_text_with_snapshot(
            text, compiled, exact_compiled, exact_map, ci_map, has_space, matched, seen
        )
        return scrubbed, matched

    def scrub_obj(self, obj: Any) -> tuple[Any, list[str]]:
        """Iteratively scrub strings in dicts (keys and values), lists, and tuples."""
        compiled, exact_compiled, exact_map, ci_map, has_space = self._snapshot()
        if compiled is None:
            return obj, []

        matched: list[str] = []
        seen: set[str] = set()

        if isinstance(obj, str):
            return (
                self._scrub_text_with_snapshot(
                    obj, compiled, exact_compiled, exact_map, ci_map, has_space, matched, seen
                ),
                matched,
            )
        if not isinstance(obj, (dict, list, tuple)):
            return obj, matched

        root: list[Any] = [None]
        # Stack ops:
        #   (0, node, parent, slot) -> visit node and store into parent[slot]
        #   (1, key, val, target_dict) -> scrub dict key, then push visit for val
        #   (2, buf, parent, slot) -> freeze tuple(buf) into parent[slot]
        stack: list[tuple[int, Any, Any, Any]] = [(0, obj, root, 0)]
        while stack:
            op, a, b, c = stack.pop()
            if op == 2:
                b[c] = tuple(a)
                continue
            if op == 1:
                new_k = (
                    self._scrub_text_with_snapshot(
                        a, compiled, exact_compiled, exact_map, ci_map, has_space, matched, seen
                    )
                    if isinstance(a, str)
                    else a
                )
                c[new_k] = None
                stack.append((0, b, c, new_k))
                continue

            node, parent, slot = a, b, c
            if isinstance(node, str):
                parent[slot] = self._scrub_text_with_snapshot(
                    node, compiled, exact_compiled, exact_map, ci_map, has_space, matched, seen
                )
            elif isinstance(node, dict):
                out_dict: dict[Any, Any] = {}
                parent[slot] = out_dict
                items = list(node.items())
                for k, v in reversed(items):
                    stack.append((1, k, v, out_dict))
            elif isinstance(node, list):
                out_list: list[Any] = [None] * len(node)
                parent[slot] = out_list
                for idx in range(len(node) - 1, -1, -1):
                    stack.append((0, node[idx], out_list, idx))
            elif isinstance(node, tuple):
                buf: list[Any] = [None] * len(node)
                stack.append((2, buf, parent, slot))
                for idx in range(len(node) - 1, -1, -1):
                    stack.append((0, node[idx], buf, idx))
            else:
                parent[slot] = node

        return root[0], matched


def _tokenize_identifier(name: str) -> list[str]:
    return [tok.lower() for tok in _IDENT_TOKEN_RE.findall(name)]


def _is_dangerous_tool_name(tool_name: str) -> bool:
    stripped = tool_name.strip()
    if DANGEROUS_SINK_RE.search(tool_name) or DANGEROUS_SINK_RE.search(stripped):
        return True
    tokens = _tokenize_identifier(stripped)
    if any(tok in _DANGEROUS_TOOL_TOKENS for tok in tokens):
        return True
    for i in range(len(tokens) - 1):
        if (tokens[i], tokens[i + 1]) in _DANGEROUS_TOOL_BIGRAMS:
            return True
    return False


def _is_dangerous_field_path(path_segments: Sequence[str | int]) -> bool:
    for seg in path_segments:
        if not isinstance(seg, str):
            continue
        tokens = _tokenize_identifier(seg)
        if any(tok in _DANGEROUS_FIELD_TOKENS for tok in tokens):
            return True
    return False


def _format_field_path(segments: Sequence[str | int]) -> str:
    parts: list[str] = []
    for seg in segments:
        if isinstance(seg, int):
            parts.append(f"[{seg}]")
        elif parts:
            parts.append(f".{seg}")
        else:
            parts.append(seg)
    return "".join(parts)


def _key_is_url_field(key: str | None) -> bool:
    if not key:
        return False
    lowered = key.lower()
    if any(frag in lowered for frag in _URL_KEY_SUBSTRINGS):
        return True
    tokens = _tokenize_identifier(key)
    if any(tok in _URL_KEY_TOKENS for tok in tokens):
        return True
    return any(lowered.endswith(frag) for frag in _URL_KEY_FRAGMENTS)


def _key_allows_bare_host(key: str | None) -> bool:
    if not key:
        return False
    tokens = _tokenize_identifier(key)
    if any(
        tok
        in {"url", "uri", "href", "link", "links", "webhook", "callback", "redirect", "endpoint"}
        for tok in tokens
    ):
        return False
    return any(tok in _HOST_ONLY_KEY_TOKENS for tok in tokens)


def _str_looks_like_url(value: str) -> bool:
    stripped = value.lstrip().lower()
    return stripped.startswith(("http://", "https://", "ws://", "wss://", "//"))


def _sentinelize_handles(text: str) -> tuple[str, dict[str, str]]:
    """Replace every valid secret handle with a collision-free URL-safe sentinel."""
    if _HANDLE_PREFIX_LOWER not in text:
        return text, {}
    prefix = "mcpgovsentinel"
    lowered = text.lower()
    while prefix in lowered:
        prefix += "x"
    sentinel_to_secret: dict[str, str] = {}
    counter = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal counter
        token = f"{prefix}{counter}z"
        counter += 1
        sentinel_to_secret[token] = match.group("name")
        return token

    replaced = SECRET_HANDLE_RE.sub(_sub, text)
    return replaced, sentinel_to_secret


def _trim_embedded_url(candidate: str) -> str:
    out = candidate
    while out:
        last = out[-1]
        should_trim = (
            last in ",;"
            or (last == ")" and out.count(")") > out.count("("))
            or (last == "]" and out.count("]") > out.count("["))
            or (last == "}" and out.count("}") > out.count("{"))
        )
        if should_trim:
            out = out[:-1]
        else:
            break
    return out


def _extract_embedded_urls(sentinel_text: str) -> list[str]:
    urls: list[str] = []
    scheme_spans: list[tuple[int, int]] = []
    for m in _EMBEDDED_SCHEME_URL_RE.finditer(sentinel_text):
        scheme_spans.append(m.span())
        trimmed = _trim_embedded_url(m.group(1))
        if trimmed:
            urls.append(trimmed)
    for m in _EMBEDDED_PROTO_REL_URL_RE.finditer(sentinel_text):
        start, end = m.span()
        if any(s_start <= start and end <= s_end for s_start, s_end in scheme_spans):
            continue
        trimmed = _trim_embedded_url(m.group(0))
        if trimmed:
            urls.append(trimmed)
    return urls


def _validate_bare_host(raw_value: str, allowed_domains: set[str]) -> bool:
    if not isinstance(raw_value, str) or not raw_value:
        return False
    if "\\" in raw_value:
        return False
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw_value):
        return False
    if "://" in raw_value or raw_value.startswith("//"):
        return False
    if any(c in raw_value for c in "/@?#%"):
        return False
    if raw_value.count(":") >= 2 and not raw_value.startswith("["):
        host = _validate_host_string(raw_value)
        return host is not None and host in allowed_domains
    try:
        parsed = urlsplit(f"https://{raw_value}")
        _ = parsed.port
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    if parsed.path or parsed.query or parsed.fragment:
        return False
    host = _validate_host_string(parsed.hostname or "")
    return host is not None and host in allowed_domains


def _validate_copresent_url(raw_url: str, allowed_domains: set[str]) -> bool:
    if not isinstance(raw_url, str) or not raw_url:
        return False
    sentinel_url, sentinel_map = _sentinelize_handles(raw_url)
    if "\\" in sentinel_url:
        return False
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in sentinel_url):
        return False

    try:
        parsed = urlsplit(sentinel_url)
        _ = parsed.port
    except ValueError:
        return False

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False

    if sentinel_map:
        netloc_lower = parsed.netloc.lower()
        scheme_lower = parsed.scheme.lower()
        if any(tok in netloc_lower or tok in scheme_lower for tok in sentinel_map):
            return False

    raw_host = parsed.hostname or ""
    host = _validate_host_string(raw_host)
    if host is None:
        return False

    scheme = parsed.scheme.lower()
    if scheme in _URL_SCHEMES_STRICT:
        return host in allowed_domains
    if scheme in _URL_SCHEMES_LOCALHOST:
        return host in _LOCALHOST_HOSTS and host in allowed_domains
    return False


def _inspect_url_handle_placement(
    sentinel_url: str,
    sentinel_to_secret: Mapping[str, str],
    *,
    is_host_only_field: bool = False,
) -> tuple[set[str], set[str]]:
    """Classify handles inside a URL as unconditionally forbidden vs query-gated."""
    forbidden_always: set[str] = set()
    query_gated: set[str] = set()
    if not sentinel_to_secret:
        return forbidden_always, query_gated

    lowered = sentinel_url.lower()
    present = {tok: sec for tok, sec in sentinel_to_secret.items() if tok in lowered}
    if not present:
        return forbidden_always, query_gated

    stripped = sentinel_url.lstrip()
    has_scheme_or_proto_rel = bool(_SCHEME_PREFIX_RE.match(stripped) or stripped.startswith("//"))
    if not has_scheme_or_proto_rel and is_host_only_field:
        forbidden_always.update(present.values())
        return forbidden_always, query_gated

    try:
        parsed = urlsplit(stripped)
    except ValueError:
        forbidden_always.update(present.values())
        return forbidden_always, query_gated

    scheme_l = parsed.scheme.lower()
    netloc_l = parsed.netloc.lower()
    path_l = parsed.path.lower()
    query_l = parsed.query.lower()
    frag_l = parsed.fragment.lower()

    for tok, sec in present.items():
        if tok in scheme_l or tok in netloc_l:
            forbidden_always.add(sec)
        elif tok in path_l or tok in query_l or tok in frag_l:
            query_gated.add(sec)
        else:
            forbidden_always.add(sec)

    return forbidden_always, query_gated


def _handle_in_url_query_or_fragment(value: str, key: str | None) -> bool:
    sentinel_val, sentinel_map = _sentinelize_handles(value)
    if not sentinel_map:
        return False
    stripped = sentinel_val.lstrip()
    candidates: list[tuple[str, bool]] = []
    if (
        _str_looks_like_url(sentinel_val)
        or _SCHEME_PREFIX_RE.match(stripped)
        or _key_is_url_field(key)
    ):
        candidates.append((sentinel_val, _key_allows_bare_host(key)))
    for emb in _extract_embedded_urls(sentinel_val):
        candidates.append((emb, False))
    for cand, host_only in candidates:
        always, gated = _inspect_url_handle_placement(
            cand, sentinel_map, is_host_only_field=host_only
        )
        if always or gated:
            return True
    return False


def _contains_handle_prefix_ci(node: Any) -> bool:
    stack: list[Any] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _HANDLE_PREFIX_LOWER in cur.lower():
                return True
        elif isinstance(cur, Mapping):
            for k, v in cur.items():
                if isinstance(k, str) and _HANDLE_PREFIX_LOWER in k.lower():
                    return True
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _decode_json_sequence(text: str) -> list[Any] | None:
    """Decode whitespace-separated JSON values, or return None if any part is not JSON."""
    decoder = json.JSONDecoder()
    values: list[Any] = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        try:
            value, pos = decoder.raw_decode(text, pos)
        except (ValueError, RecursionError):
            return None
        values.append(value)
    return values


class VaultBroker:
    """Stateless per-frame blind-secret authorization and handle resolver."""

    def __init__(
        self,
        vault_path: Path | str,
        *,
        env_key: str | None = None,
        passphrase: str | None = None,
        key_dir: Path | None = None,
    ) -> None:
        self._vault_path = Path(vault_path)
        self._env_key = env_key
        self._passphrase = passphrase
        self._key_dir = Path(key_dir) if key_dir is not None else None
        self._lock = threading.Lock()
        self._vmk: bytes | None = None
        self._cached_raw: bytes | None = None
        self._cached_doc: dict[str, Any] | None = None

    def _ensure_unlocked_doc(self) -> tuple[bytes, dict[str, Any]]:
        with self._lock:
            try:
                _reject_symlink_or_junction(self._vault_path)
                raw_bytes = self._vault_path.read_bytes()
            except (OSError, VaultError) as exc:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE) from exc

            if self._cached_doc is None or self._cached_raw != raw_bytes:
                try:
                    doc = json.loads(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise VaultAccessDenied(OPAQUE_DENY_MESSAGE) from exc
                version = doc.get("version") if isinstance(doc, dict) else None
                if (
                    not isinstance(doc, dict)
                    or type(version) is not int
                    or version != VAULT_VERSION
                    or not isinstance(doc.get("key_slots"), list)
                    or not isinstance(doc.get("entries"), dict)
                ):
                    raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
                try:
                    _validate_vault_id(doc.get("vault_id"))
                except VaultIntegrityError as exc:
                    raise VaultAccessDenied(OPAQUE_DENY_MESSAGE) from exc
                self._cached_doc = doc
                self._cached_raw = raw_bytes
                # Invalidate cached VMK on any on-disk vault mutation (re-init/rotation/slot edit).
                self._vmk = None

            if self._vmk is None:
                try:
                    self._vmk = _unlock_vmk_from_doc(
                        self._cached_doc,
                        env_key=self._env_key,
                        passphrase=self._passphrase,
                        key_dir=self._key_dir,
                    )
                except (VaultError, InvalidTag) as exc:
                    raise VaultAccessDenied(OPAQUE_DENY_MESSAGE) from exc

            return self._vmk, self._cached_doc

    def resolve_env_secrets(
        self,
        server_name: str,
        env_secret_map: Mapping[str, str],
        scrubber: SecretScrubber,
    ) -> dict[str, str]:
        """Resolve scoped env-var handles for ``server_name`` and register in ``scrubber``."""
        if not env_secret_map:
            return {}
        if not isinstance(server_name, str) or not server_name:
            raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

        vmk, doc = self._ensure_unlocked_doc()
        vault_id = _validate_vault_id(doc["vault_id"])
        entries = doc["entries"]

        resolved_env: dict[str, str] = {}
        to_register: list[tuple[str, str]] = []

        for env_var, handle_expr in env_secret_map.items():
            if not isinstance(env_var, str) or not env_var or not isinstance(handle_expr, str):
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
            match = SECRET_HANDLE_RE.fullmatch(handle_expr)
            if match is None:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
            secret_name = match.group("name")
            entry = entries.get(secret_name)
            if not isinstance(entry, Mapping):
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
            try:
                plaintext = _decrypt_entry(vmk, vault_id, secret_name, entry)
                scope = normalize_scope(entry.get("scope"))
            except (VaultError, InvalidTag, ValueError) as exc:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE) from exc

            if server_name not in scope["allowed_env_servers"]:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            resolved_env[env_var] = plaintext
            to_register.append((secret_name, plaintext))

        # All-or-nothing: register every secret in scrubber BEFORE returning.
        for secret_name, plaintext in to_register:
            scrubber.register(secret_name, plaintext)
        return resolved_env

    def resolve_call_arguments(
        self,
        server_name: str,
        tool_name: str,
        arguments: Any,
        scrubber: SecretScrubber,
    ) -> tuple[Any, list[str]]:
        """Authorize and resolve all secret handles in ``arguments`` atomically.

        Never mutates ``arguments``. Returns ``(substituted_copy, handles)``.
        Raises ``VaultAccessDenied(OPAQUE_DENY_MESSAGE)`` on any policy or
        cryptographic failure.
        """
        # Zero-overhead fast path when no secret handle prefix appears anywhere.
        if not _contains_handle_prefix_ci(arguments):
            return arguments, []

        # Walk arguments iteratively to collect handles, URL/host candidates, and placement.
        # Tuple: (path_segments, field_path, secret_name, handle_str)
        handle_occurrences: list[tuple[tuple[str | int, ...], str, str, str]] = []
        # Tuple: (sentinelized_candidate, allow_bare_host)
        url_candidates: list[tuple[str, bool]] = []
        forbidden_url_secrets: set[str] = set()
        query_gated_url_secrets: set[str] = set()
        dangerous_sink_secrets: set[str] = set()
        handle_in_dict_key = False
        malformed_handle = False
        ambiguous_handle_path = False
        json_scan_limit_exceeded = False

        def _looks_like_json_container_or_string(stripped_text: str) -> bool:
            if not stripped_text:
                return False
            first = stripped_text[0]
            if first in "{[":
                return True
            return first == '"' and len(stripped_text) >= 2 and stripped_text.rstrip().endswith('"')

        def _inspect_string_urls(
            node: str,
            leaf_key: str | None,
            sentinel_str: str,
            sentinel_map: Mapping[str, str],
            json_depth: int,
        ) -> list[tuple[Any, str | None, int]]:
            nonlocal json_scan_limit_exceeded
            stripped = sentinel_str.lstrip()
            is_url_key = _key_is_url_field(leaf_key)
            allow_bare_host = _key_allows_bare_host(leaf_key)
            has_scheme_or_proto_rel = bool(
                _str_looks_like_url(sentinel_str) or _SCHEME_PREFIX_RE.match(stripped)
            )
            if is_url_key or has_scheme_or_proto_rel:
                url_candidates.append((sentinel_str, is_url_key and allow_bare_host))
                if sentinel_map:
                    always, gated = _inspect_url_handle_placement(
                        sentinel_str,
                        sentinel_map,
                        is_host_only_field=is_url_key and allow_bare_host,
                    )
                    forbidden_url_secrets.update(always)
                    query_gated_url_secrets.update(gated)

            # Extract all embedded scheme & protocol-relative URLs from arbitrary strings.
            embedded_urls = _extract_embedded_urls(sentinel_str)
            for emb in embedded_urls:
                url_candidates.append((emb, False))
                if sentinel_map:
                    always, gated = _inspect_url_handle_placement(emb, sentinel_map)
                    forbidden_url_secrets.update(always)
                    query_gated_url_secrets.update(gated)
                # Also scan nested URLs inside query/fragment of extracted URLs.
                try:
                    parsed_emb = urlsplit(emb)
                except ValueError:
                    continue
                for sub_part in (parsed_emb.query, parsed_emb.fragment):
                    if sub_part and ("://" in sub_part or "//" in sub_part):
                        for nested in _extract_embedded_urls(sub_part):
                            url_candidates.append((nested, False))
                            if sentinel_map:
                                always_n, gated_n = _inspect_url_handle_placement(
                                    nested, sentinel_map
                                )
                                forbidden_url_secrets.update(always_n)
                                query_gated_url_secrets.update(gated_n)

            # Bounded fail-closed scan of JSON-encoded strings (depth <= _MAX_JSON_SCAN_DEPTH).
            nested_work: list[tuple[Any, str | None, int]] = []
            raw_stripped = node.lstrip()
            if _looks_like_json_container_or_string(raw_stripped):
                if len(node) > _MAX_JSON_SCAN_LEN:
                    json_scan_limit_exceeded = True
                else:
                    try:
                        parsed_json = json.loads(raw_stripped)
                    except RecursionError:
                        json_scan_limit_exceeded = True
                        parsed_json = None
                    except (json.JSONDecodeError, ValueError, TypeError):
                        # NDJSON / concatenated JSON: inspect every record; if the text only
                        # looks like JSON, an escaped or handle-bearing string is opaque.
                        parsed_json = _decode_json_sequence(raw_stripped)
                        if parsed_json is None and (
                            _HANDLE_PREFIX_LOWER in node.lower() or "\\/" in node or "\\u" in node
                        ):
                            json_scan_limit_exceeded = True

                    if isinstance(parsed_json, (dict, list)):
                        if json_depth >= _MAX_JSON_SCAN_DEPTH:
                            json_scan_limit_exceeded = True
                        else:
                            nested_work.append((parsed_json, None, json_depth + 1))
                    elif isinstance(parsed_json, str) and parsed_json != node:
                        if json_depth >= _MAX_JSON_SCAN_DEPTH:
                            json_scan_limit_exceeded = True
                        else:
                            nested_work.append((parsed_json, leaf_key, json_depth + 1))
            return nested_work

        path_stack: list[str | int] = []
        # Scan stack ops:
        #   (0, node, leaf_key, json_depth) -> visit node at current path_stack
        #   (1, seg, node, leaf_key, json_depth) -> push seg, schedule pop, visit node
        #   (2, None, None, None, 0) -> pop seg from path_stack
        scan_stack: list[tuple[int, Any, Any, Any, int]] = [(0, arguments, None, None, 0)]
        while scan_stack:
            op, a, b, c, json_depth = scan_stack.pop()
            if op == 2:
                path_stack.pop()
                continue
            if op == 1:
                path_stack.append(a)
                scan_stack.append((2, None, None, None, 0))
                scan_stack.append((0, b, c, None, json_depth))
                continue

            node, leaf_key = a, b
            if isinstance(node, str):
                sentinel_str, sentinel_map = _sentinelize_handles(node)
                prefix_count = node.lower().count(_HANDLE_PREFIX_LOWER)
                if prefix_count > 0:
                    matches = list(SECRET_HANDLE_RE.finditer(node))
                    if json_depth == 0:
                        if len(matches) != prefix_count:
                            malformed_handle = True
                        if any(
                            isinstance(seg, str) and any(ch in seg for ch in _AMBIGUOUS_KEY_CHARS)
                            for seg in path_stack
                        ):
                            ambiguous_handle_path = True
                        path_tuple = tuple(path_stack)
                        field_path = _format_field_path(path_tuple)
                        for m in matches:
                            handle_occurrences.append(
                                (path_tuple, field_path, m.group("name"), m.group(0))
                            )
                    elif _is_dangerous_field_path(path_stack):
                        for m in matches:
                            dangerous_sink_secrets.add(m.group("name"))
                nested_work = _inspect_string_urls(
                    node, leaf_key, sentinel_str, sentinel_map, json_depth
                )
                for n_obj, n_leaf, n_depth in reversed(nested_work):
                    scan_stack.append((0, n_obj, n_leaf, None, n_depth))
            elif isinstance(node, Mapping):
                items = list(node.items())
                for k, _ in items:
                    if isinstance(k, str):
                        if _HANDLE_PREFIX_LOWER in k.lower():
                            if json_depth == 0:
                                handle_in_dict_key = True
                            elif _is_dangerous_field_path((*path_stack, k)):
                                for m in SECRET_HANDLE_RE.finditer(k):
                                    dangerous_sink_secrets.add(m.group("name"))
                        if "://" in k or "//" in k:
                            k_sent, k_smap = _sentinelize_handles(k)
                            nested_k = _inspect_string_urls(k, None, k_sent, k_smap, json_depth)
                            for n_obj, n_leaf, n_depth in reversed(nested_k):
                                scan_stack.append((0, n_obj, n_leaf, None, n_depth))
                for k, v in reversed(items):
                    k_str = str(k)
                    scan_stack.append((1, k_str, v, k_str, json_depth))
            elif isinstance(node, (list, tuple)):
                for idx in range(len(node) - 1, -1, -1):
                    scan_stack.append((1, idx, node[idx], leaf_key, json_depth))

        if (
            handle_in_dict_key
            or malformed_handle
            or ambiguous_handle_path
            or json_scan_limit_exceeded
        ):
            raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

        if not handle_occurrences:
            raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

        if (
            not isinstance(server_name, str)
            or not server_name
            or not isinstance(tool_name, str)
            or not tool_name
        ):
            raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

        vmk, doc = self._ensure_unlocked_doc()
        vault_id = _validate_vault_id(doc["vault_id"])
        entries = doc["entries"]
        tool_is_dangerous_sink = _is_dangerous_tool_name(tool_name)

        # Phase 1 (All-or-nothing): validate & AEAD-decrypt EVERY occurrence first.
        decrypted: dict[str, str] = {}
        ordered_handles: list[str] = []
        seen_handles: set[str] = set()

        for path_segments, field_path, secret_name, handle_str in handle_occurrences:
            entry = entries.get(secret_name)
            if not isinstance(entry, Mapping):
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            try:
                plaintext = (
                    decrypted[secret_name]
                    if secret_name in decrypted
                    else _decrypt_entry(vmk, vault_id, secret_name, entry)
                )
                scope = normalize_scope(entry.get("scope"))
            except (VaultError, InvalidTag, ValueError) as exc:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE) from exc

            # Hard sink denylist check (tool name, outer field segments, AND nested JSON keys).
            is_dangerous_sink = (
                tool_is_dangerous_sink
                or _is_dangerous_field_path(path_segments)
                or secret_name in dangerous_sink_secrets
            )
            if is_dangerous_sink and not scope["allow_dangerous_sink"]:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            # Exact stateless tuple scope binding: "server:tool:field_path".
            expected_tuple = f"{server_name}:{tool_name}:{field_path}"
            if expected_tuple not in scope["allowed_calls"]:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            # Unconditionally forbid handles inside URL scheme/netloc/userinfo/host/port.
            if secret_name in forbidden_url_secrets:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            # Block handle in URL path, query, or fragment unless explicitly allowed.
            if not scope["allow_in_url_query"] and secret_name in query_gated_url_secrets:
                raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            # Co-present URL & host enforcement when url_allow_domains is non-empty.
            url_allow = scope["url_allow_domains"]
            if url_allow:
                if not url_candidates:
                    raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
                allow_set = set(url_allow)
                for candidate, allow_bare_host in url_candidates:
                    valid_candidate = _validate_copresent_url(candidate, allow_set) or (
                        allow_bare_host and _validate_bare_host(candidate, allow_set)
                    )
                    if not valid_candidate:
                        raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)

            decrypted[secret_name] = plaintext
            if handle_str not in seen_handles:
                seen_handles.add(handle_str)
                ordered_handles.append(handle_str)

        # Build substituted copy iteratively BEFORE registering in scrubber so post-substitution
        # fail-closed checks preserve all-or-nothing atomicity without recursion depth limits.
        def _substitute(root_node: Any) -> Any:
            if isinstance(root_node, str):
                if _HANDLE_PREFIX_LOWER not in root_node.lower():
                    return root_node
                out_s = SECRET_HANDLE_RE.sub(lambda m: decrypted[m.group("name")], root_node)
                if _HANDLE_PREFIX_LOWER in out_s.lower():
                    raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
                return out_s
            if not isinstance(root_node, (Mapping, list, tuple)):
                return root_node

            holder: list[Any] = [None]
            # Ops: (0, node, parent, slot) -> visit; (1, buf, parent, slot) -> freeze tuple
            sub_stack: list[tuple[int, Any, Any, Any]] = [(0, root_node, holder, 0)]
            while sub_stack:
                op, a, b, c = sub_stack.pop()
                if op == 1:
                    b[c] = tuple(a)
                    continue
                node, parent, slot = a, b, c
                if isinstance(node, str):
                    if _HANDLE_PREFIX_LOWER not in node.lower():
                        parent[slot] = node
                    else:
                        out = SECRET_HANDLE_RE.sub(lambda m: decrypted[m.group("name")], node)
                        if _HANDLE_PREFIX_LOWER in out.lower():
                            raise VaultAccessDenied(OPAQUE_DENY_MESSAGE)
                        parent[slot] = out
                elif isinstance(node, Mapping):
                    out_dict: dict[Any, Any] = {}
                    parent[slot] = out_dict
                    items = list(node.items())
                    for k, _ in items:
                        out_dict[k] = None
                    for k, v in reversed(items):
                        sub_stack.append((0, v, out_dict, k))
                elif isinstance(node, list):
                    out_list: list[Any] = [None] * len(node)
                    parent[slot] = out_list
                    for idx in range(len(node) - 1, -1, -1):
                        sub_stack.append((0, node[idx], out_list, idx))
                elif isinstance(node, tuple):
                    buf: list[Any] = [None] * len(node)
                    sub_stack.append((1, buf, parent, slot))
                    for idx in range(len(node) - 1, -1, -1):
                        sub_stack.append((0, node[idx], buf, idx))
                else:
                    parent[slot] = node
            return holder[0]

        substituted = _substitute(arguments)

        # Phase 2: All checks passed! Register EVERY secret in scrubber before returning.
        for secret_name, plaintext in decrypted.items():
            scrubber.register(secret_name, plaintext)

        return substituted, ordered_handles
