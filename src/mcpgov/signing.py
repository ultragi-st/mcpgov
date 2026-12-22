"""Ed25519 audit receipt signing and verification.

Pure Python 3.12 stdlib + ``cryptography`` Ed25519 primitives only
(strictly zero Pydantic imports so ``mcpgov.wrap`` can lazy-load this module
on the runtime hot path without pulling in Pydantic).

Cryptographic model:
- Keys are standard PEM-encoded Ed25519 keypairs (PKCS#8 private key with
  ``0o600`` POSIX permissions; SubjectPublicKeyInfo public key with ``0o644``).
- ``key_id`` is the first 16 lowercase hex characters of
  ``SHA-256(raw 32-byte Ed25519 public key)``.
- Every audit record signature binds ``b"mcpgov.audit.v1:"`` concatenated with
  the RFC-8785-style NFC-normalized canonical JSON representation of the record
  excluding ``"ed25519_sig"`` (covering ``seq``, ``ts``, ``server``, ``event``,
  ``decision``, ``method``, ``tool``, ``rule``, ``reason``, ``args_sha256``,
  ``prev_sha256``, ``entry_sha256``, ``run_nonce``, ``policy_sha256``,
  ``key_id``, and any additional fields).
- Symlinks and NTFS junctions are rejected on key paths and their ancestors
  before reading or writing key material.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_SIGNING_KEY_NAME = "audit-ed25519"
SIGNING_DOMAIN_PREFIX = b"mcpgov.audit.v1:"

_B64URL_UNPADDED_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ED25519_SIG_LEN = 64
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

__all__ = [
    "DEFAULT_SIGNING_KEY_NAME",
    "SIGNING_DOMAIN_PREFIX",
    "SigningError",
    "canonical_receipt_payload",
    "compute_key_id",
    "default_signing_key_dir",
    "export_public_key_pem",
    "generate_signing_keypair",
    "load_private_key",
    "load_public_key",
    "nfc_canonicalize",
    "sign_audit_record",
    "verify_audit_record_signature",
]


class SigningError(Exception):
    """Raised when Ed25519 signing key custody, loading, or verification fails."""


def default_signing_key_dir() -> Path:
    """Return the default out-of-repo directory for Ed25519 audit signing keys."""
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
        return base / "mcpgov" / "keys"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "mcpgov" / "keys"


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and bool(is_junction()):
            return True
        if sys.platform == "win32":
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            if isinstance(attrs, int) and (attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0:
                return True
    except OSError:
        return False
    return False


def _harden_win32_private_key_acl(path: Path) -> None:
    """Restrict NTFS ACL on ``path`` to the current user SID (best-effort on non-NTFS)."""
    if sys.platform != "win32":
        return
    import ctypes
    from ctypes import wintypes

    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL

        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

        token_query = 0x0008
        token_user = 1
        sddl_revision_1 = 1
        se_file_object = 1
        dacl_sec_info = 0x00000004
        protected_dacl_sec_info = 0x80000000

        h_token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), token_query, ctypes.byref(h_token)
        ):
            return
        try:
            needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(h_token, token_user, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                return
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(
                h_token, token_user, buf, needed, ctypes.byref(needed)
            ):
                return
            sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
            sid_str = wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str)):
                return
            try:
                user_sid = sid_str.value
            finally:
                kernel32.LocalFree(sid_str)
        finally:
            kernel32.CloseHandle(h_token)

        if not user_sid:
            return
        sddl = f"D:P(A;;FA;;;{user_sid})"
        sd = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, sddl_revision_1, ctypes.byref(sd), None
        ):
            return
        try:
            dacl_present = wintypes.BOOL()
            dacl = ctypes.c_void_p()
            dacl_defaulted = wintypes.BOOL()
            if not advapi32.GetSecurityDescriptorDacl(
                sd, ctypes.byref(dacl_present), ctypes.byref(dacl), ctypes.byref(dacl_defaulted)
            ):
                return
            advapi32.SetNamedSecurityInfoW(
                str(path),
                se_file_object,
                dacl_sec_info | protected_dacl_sec_info,
                None,
                None,
                dacl,
                None,
            )
        finally:
            kernel32.LocalFree(sd)
    except (AttributeError, OSError, ValueError):
        return


def _reject_symlink_or_junction(path: Path) -> None:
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
            raise SigningError(f"Refusing symlink or junction in signing key path: {candidate}")


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    _reject_symlink_or_junction(path)
    parent_existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed and sys.platform != "win32" and mode == 0o600:
        with contextlib.suppress(OSError):
            os.chmod(path.parent, 0o700)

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
        elif mode == 0o600:
            _harden_win32_private_key_acl(tmp_path)
        _reject_symlink_or_junction(path)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _default_public_key_path(private_key_path: Path) -> Path:
    if private_key_path.suffix.lower() == ".pem":
        return private_key_path.with_suffix(".pub.pem")
    return Path(f"{private_key_path}.pub.pem")


def compute_key_id(public_key: Ed25519PublicKey) -> str:
    """Return the first 16 lowercase hex chars of SHA-256(raw 32-byte Ed25519 public key)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def generate_signing_keypair(
    private_key_path: Path,
    *,
    public_key_path: Path | None = None,
    force: bool = False,
) -> dict[str, str]:
    """Generate an Ed25519 keypair and atomically write PEM key files.

    Private key is written with ``0o600`` on POSIX; public key is written with
    ``0o644``. Refuses to overwrite existing key files unless ``force=True``.
    """
    priv_path = Path(private_key_path)
    pub_path = (
        Path(public_key_path)
        if public_key_path is not None
        else _default_public_key_path(priv_path)
    )

    _reject_symlink_or_junction(priv_path)
    _reject_symlink_or_junction(pub_path)

    if priv_path.resolve() == pub_path.resolve():
        raise SigningError(f"Signing private and public key paths must be distinct: {priv_path}")

    if not force:
        if priv_path.exists():
            raise FileExistsError(
                f"Signing private key already exists: {priv_path} (pass force=True to overwrite)"
            )
        if pub_path.exists():
            raise FileExistsError(
                f"Signing public key already exists: {pub_path} (pass force=True to overwrite)"
            )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    _atomic_write_bytes(priv_path, priv_pem, mode=0o600)
    _atomic_write_bytes(pub_path, pub_pem, mode=0o644)

    return {
        "key_id": compute_key_id(public_key),
        "private_key_path": str(priv_path),
        "public_key_path": str(pub_path),
        "public_key_pem": pub_pem.decode("ascii"),
    }


def load_private_key(path: Path) -> tuple[Ed25519PrivateKey, str]:
    """Load an Ed25519 private key PEM file, enforcing symlink & POSIX ``0o600`` checks."""
    key_path = Path(path)
    _reject_symlink_or_junction(key_path)
    try:
        st = os.lstat(key_path)
    except OSError as exc:
        raise SigningError(f"Signing private key not found: {key_path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SigningError(f"Signing private key must be a regular file: {key_path}")
    if sys.platform != "win32" and (st.st_mode & 0o077) != 0:
        raise SigningError(
            f"Signing private key permissions too permissive ({oct(stat.S_IMODE(st.st_mode))}); "
            "expected 0o600"
        )
    try:
        raw = key_path.read_bytes()
        loaded = serialization.load_pem_private_key(raw, password=None)
    except Exception as exc:
        raise SigningError(f"Failed to parse Ed25519 private key {key_path}: {exc}") from exc
    if not isinstance(loaded, Ed25519PrivateKey):
        raise SigningError(
            f"Expected Ed25519 private key in {key_path}, got {type(loaded).__name__}"
        )
    return loaded, compute_key_id(loaded.public_key())


def load_public_key(path: Path) -> tuple[Ed25519PublicKey, str]:
    """Load an Ed25519 public key PEM file, rejecting symlinks and junctions."""
    key_path = Path(path)
    _reject_symlink_or_junction(key_path)
    try:
        st = os.lstat(key_path)
    except OSError as exc:
        raise SigningError(f"Signing public key not found: {key_path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SigningError(f"Signing public key must be a regular file: {key_path}")
    try:
        raw = key_path.read_bytes()
        loaded = serialization.load_pem_public_key(raw)
    except Exception as exc:
        raise SigningError(f"Failed to parse Ed25519 public key {key_path}: {exc}") from exc
    if not isinstance(loaded, Ed25519PublicKey):
        raise SigningError(
            f"Expected Ed25519 public key in {key_path}, got {type(loaded).__name__}"
        )
    return loaded, compute_key_id(loaded)


def export_public_key_pem(private_key_path: Path) -> str:
    """Derive and return the PEM-encoded Ed25519 public key for ``private_key_path``."""
    private_key, _ = load_private_key(private_key_path)
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub_pem.decode("ascii")


def nfc_canonicalize(obj: Any, *, _depth: int = 0) -> Any:
    """Recursively NFC-normalize strings and mapping keys, rejecting post-NFC key collisions."""
    if _depth > 128:
        raise ValueError("Maximum JSON nesting depth exceeded during NFC canonicalization")
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            nk = unicodedata.normalize("NFC", str(k))
            if nk in out:
                raise ValueError(f"Duplicate key after NFC normalization: {nk!r}")
            out[nk] = nfc_canonicalize(v, _depth=_depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [nfc_canonicalize(item, _depth=_depth + 1) for item in obj]
    return obj


def canonical_receipt_payload(record: Mapping[str, Any]) -> bytes:
    """Serialize an audit record to canonical NFC JSON bytes excluding ``ed25519_sig``."""
    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")
    body: dict[str, Any] = {}
    for k, v in record.items():
        nk = unicodedata.normalize("NFC", str(k))
        if nk == "ed25519_sig":
            continue
        if nk in body:
            raise ValueError(f"Duplicate key after NFC normalization: {nk!r}")
        body[nk] = nfc_canonicalize(v)
    raw = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return raw.encode("utf-8")


def sign_audit_record(record: Mapping[str, Any], private_key: Ed25519PrivateKey) -> str:
    """Sign an audit record with Ed25519 and return an unpadded base64url signature."""
    payload = SIGNING_DOMAIN_PREFIX + canonical_receipt_payload(record)
    sig_bytes = private_key.sign(payload)
    return base64.urlsafe_b64encode(sig_bytes).decode("ascii").rstrip("=")


def _key_ids_equal(a: str, b: str) -> bool:
    """Constant-time compare; ``compare_digest`` raises TypeError on non-ASCII strings."""
    return a.isascii() and b.isascii() and hmac.compare_digest(a, b)


def verify_audit_record_signature(
    record: Mapping[str, Any],
    public_key: Ed25519PublicKey,
    *,
    expected_key_id: str | None = None,
) -> tuple[bool, str | None]:
    """Verify the Ed25519 signature and ``key_id`` on an audit record."""
    if not isinstance(record, Mapping):
        return False, "record must be a mapping"

    actual_pub_key_id = compute_key_id(public_key)
    if expected_key_id is not None and not _key_ids_equal(expected_key_id, actual_pub_key_id):
        return (
            False,
            f"expected_key_id {expected_key_id!r} does not match public key {actual_pub_key_id!r}",
        )

    rec_key_id = record.get("key_id")
    if expected_key_id is not None:
        if not isinstance(rec_key_id, str) or not _key_ids_equal(rec_key_id, expected_key_id):
            return (
                False,
                f"key_id mismatch (record={rec_key_id!r}, expected={expected_key_id!r})",
            )
    elif rec_key_id is not None and (
        not isinstance(rec_key_id, str) or not _key_ids_equal(rec_key_id, actual_pub_key_id)
    ):
        return (
            False,
            f"key_id mismatch (record={rec_key_id!r}, public_key={actual_pub_key_id!r})",
        )

    raw_sig = record.get("ed25519_sig")
    if not isinstance(raw_sig, str) or not raw_sig:
        return False, "missing ed25519_sig"
    if not _B64URL_UNPADDED_RE.fullmatch(raw_sig):
        return False, "malformed base64url ed25519_sig"

    padded = raw_sig + ("=" * (-len(raw_sig) % 4))
    try:
        sig_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return False, "invalid base64url encoding in ed25519_sig"
    if len(sig_bytes) != _ED25519_SIG_LEN:
        return False, f"invalid Ed25519 signature length ({len(sig_bytes)} != {_ED25519_SIG_LEN})"

    try:
        payload = SIGNING_DOMAIN_PREFIX + canonical_receipt_payload(record)
    except (TypeError, ValueError) as exc:
        return False, f"non-canonical audit record payload: {exc}"

    try:
        public_key.verify(sig_bytes, payload)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    return True, None
