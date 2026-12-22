"""Command-line interface for mcpgov."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import hashlib
import importlib
import json
import os
import re
import sys
import tempfile
import tomllib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from mcpgov import __version__
from mcpgov.jsonc import loads_jsonc
from mcpgov.taint import (
    DEFAULT_TAINT_STATE_REL_PATH,
    DEFAULT_TAINT_TTL_SECONDS,
    get_taint_status,
    mark_taint_state,
    reset_taint_state,
)
from mcpgov.vault import (
    DEFAULT_VAULT_REL_PATH,
    ENV_VAULT_PASSPHRASE,
    VaultError,
    VaultLockedError,
    init_vault,
    list_secrets,
    remove_secret,
    set_secret,
    validate_secret_name,
    verify_vault,
)
from mcpgov.wrap import _AuditChainWriter, load_policy_dict, run_wrap

if TYPE_CHECKING:
    from mcpgov.models import AuditBundle, McpServerSpec
    from mcpgov.policy import HardenChange

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "ValidationError": ("pydantic", "ValidationError"),
    "analyze_bundle": ("mcpgov.analyze", "analyze_bundle"),
    "format_doctor_json": ("mcpgov.doctor", "format_doctor_json"),
    "format_doctor_text": ("mcpgov.doctor", "format_doctor_text"),
    "run_doctor": ("mcpgov.doctor", "run_doctor"),
    "to_annex_iv_markdown": ("mcpgov.export", "to_annex_iv_markdown"),
    "to_json": ("mcpgov.export", "to_json"),
    "to_oscal_assessment_results": ("mcpgov.export", "to_oscal_assessment_results"),
    "to_oscal_component_definition": ("mcpgov.export", "to_oscal_component_definition"),
    "to_sarif": ("mcpgov.export", "to_sarif"),
    "collect_extended_inputs": ("mcpgov.ingest", "collect_extended_inputs"),
    "LockfileError": ("mcpgov.lock", "LockfileError"),
    "ProbeError": ("mcpgov.lock", "ProbeError"),
    "build_lockfile": ("mcpgov.lock", "build_lockfile"),
    "diff_lockfiles": ("mcpgov.lock", "diff_lockfiles"),
    "format_diff_json": ("mcpgov.lock", "format_diff_json"),
    "format_diff_sarif": ("mcpgov.lock", "format_diff_sarif"),
    "format_diff_text": ("mcpgov.lock", "format_diff_text"),
    "load_lockfile": ("mcpgov.lock", "load_lockfile"),
    "load_tools_snapshot": ("mcpgov.lock", "load_tools_snapshot"),
    "verify_lockfile_integrity": ("mcpgov.lock", "verify_lockfile_integrity"),
    "write_lockfile": ("mcpgov.lock", "write_lockfile"),
    "ArtifactKind": ("mcpgov.models", "ArtifactKind"),
    "AssessmentStatus": ("mcpgov.models", "AssessmentStatus"),
    "AuditBundle": ("mcpgov.models", "AuditBundle"),
    "McpServerSpec": ("mcpgov.models", "McpServerSpec"),
    "Severity": ("mcpgov.models", "Severity"),
    "TransportKind": ("mcpgov.models", "TransportKind"),
    "harden_workspace": ("mcpgov.policy", "harden_workspace"),
    "init_policy": ("mcpgov.policy", "init_policy"),
    "tighten_policy": ("mcpgov.policy", "tighten_policy"),
    "verify_audit_jsonl": ("mcpgov.policy", "verify_audit_jsonl"),
    "verify_audit_jsonl_detailed": ("mcpgov.policy", "verify_audit_jsonl_detailed"),
    "DEFAULT_SIGNING_KEY_NAME": ("mcpgov.signing", "DEFAULT_SIGNING_KEY_NAME"),
    "SigningError": ("mcpgov.signing", "SigningError"),
    "default_signing_key_dir": ("mcpgov.signing", "default_signing_key_dir"),
    "export_public_key_pem": ("mcpgov.signing", "export_public_key_pem"),
    "generate_signing_keypair": ("mcpgov.signing", "generate_signing_keypair"),
    "SetupConfirmationRequiredError": ("mcpgov.ux", "SetupConfirmationRequiredError"),
    "format_demo_json": ("mcpgov.ux", "format_demo_json"),
    "format_demo_text": ("mcpgov.ux", "format_demo_text"),
    "format_setup_json": ("mcpgov.ux", "format_setup_json"),
    "format_setup_text": ("mcpgov.ux", "format_setup_text"),
    "run_demo": ("mcpgov.ux", "run_demo"),
    "run_setup": ("mcpgov.ux", "run_setup"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        mod_name, attr_name = target
        mod = importlib.import_module(mod_name)
        val = getattr(mod, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_ALL_FORMATS: tuple[str, ...] = ("json", "sarif", "oscal-ar", "oscal-cd", "annex-iv")
_CORE_HARDEN_CLIENTS: tuple[str, ...] = ("claude", "opencode", "codex", "vscode")
_ALL_HARDEN_CLIENTS: tuple[str, ...] = (
    "claude",
    "opencode",
    "codex",
    "vscode",
    "cursor",
    "gemini",
    "antigravity",
    "openclaw",
)

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_FAIL_ON_CHOICES: tuple[str, ...] = ("none", "info", "low", "medium", "high", "critical")

_VERIFIED_SOURCE_KINDS: frozenset[str] = frozenset(
    {
        "source_python",
        "source_ts",
        "source_js",
    }
)

_VERIFIED_REQUIRED_KINDS: frozenset[str] = frozenset(
    {
        "mcp_config",
        "client_config",
        "tool_manifest",
        "instruction",
        "skill_bundle",
        "skill_script",
        *_VERIFIED_SOURCE_KINDS,
    }
)

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _parse_formats(raw_formats: Sequence[str]) -> list[str]:
    selected: list[str] = []
    for item in raw_formats:
        for token in item.split(","):
            fmt = token.strip().lower()
            if not fmt:
                continue
            if fmt == "all":
                for f in _ALL_FORMATS:
                    if f not in selected:
                        selected.append(f)
            elif fmt in _ALL_FORMATS:
                if fmt not in selected:
                    selected.append(fmt)
            else:
                valid = ", ".join((*_ALL_FORMATS, "all"))
                raise ValueError(f"Unsupported format {fmt!r}. Valid choices: {valid}")
    return selected or ["json"]


def _parse_generated_at(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    normalized = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(
            "--generated-at must include a timezone offset (e.g., 2026-01-01T00:00:00Z)"
        )
    return dt


def _parse_allow_env(raw_items: Sequence[str]) -> list[str]:
    allowed: list[str] = []
    for item in raw_items:
        for token in item.split(","):
            name = token.strip()
            if not name:
                continue
            if "=" in name:
                raise ValueError(
                    f"--allow-env expects variable names only (never KEY=VALUE): {name!r}"
                )
            if name not in allowed:
                allowed.append(name)
    return allowed


def _parse_tools_snapshots(raw_items: Sequence[str]) -> dict[str, list[dict[str, Any]]]:
    from mcpgov.lock import load_tools_snapshot

    snapshots: dict[str, list[dict[str, Any]]] = {}
    for item in raw_items:
        if "=" not in item:
            raise ValueError(f"--tools-snapshot must use SERVER=PATH format, got: {item!r}")
        server_name, snap_path_str = item.split("=", 1)
        server_name = server_name.strip()
        snap_path_str = snap_path_str.strip()
        if not server_name or not snap_path_str:
            raise ValueError(f"--tools-snapshot requires non-empty SERVER and PATH: {item!r}")
        snapshots[server_name] = load_tools_snapshot(Path(snap_path_str))
    return snapshots


def _parse_harden_clients(raw_items: Sequence[str]) -> tuple[str, ...]:
    if not raw_items:
        return ("all",)
    selected: list[str] = []
    for item in raw_items:
        for token in item.split(","):
            name = token.strip().lower()
            if not name:
                continue
            if name not in selected:
                selected.append(name)
    return tuple(selected) if selected else ("all",)


def _canonical_json_dumps(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _write_outputs(bundle: AuditBundle, out_dir: Path, formats: Sequence[str]) -> dict[str, Path]:
    from mcpgov.export import (
        to_annex_iv_markdown,
        to_json,
        to_oscal_assessment_results,
        to_oscal_component_definition,
        to_sarif,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    if "json" in formats:
        path = out_dir / "bundle.json"
        path.write_text(_canonical_json_dumps(to_json(bundle)), encoding="utf-8")
        written["json"] = path

    if "sarif" in formats:
        path = out_dir / "results.sarif.json"
        path.write_text(_canonical_json_dumps(to_sarif(bundle)), encoding="utf-8")
        written["sarif"] = path

    if "oscal-ar" in formats:
        path = out_dir / "oscal-assessment-results.json"
        path.write_text(
            _canonical_json_dumps(to_oscal_assessment_results(bundle)), encoding="utf-8"
        )
        written["oscal-ar"] = path

    if "oscal-cd" in formats:
        path = out_dir / "oscal-component-definition.json"
        path.write_text(
            _canonical_json_dumps(to_oscal_component_definition(bundle)), encoding="utf-8"
        )
        written["oscal-cd"] = path

    if "annex-iv" in formats:
        path = out_dir / "annex-iv.md"
        path.write_text(to_annex_iv_markdown(bundle), encoding="utf-8")
        written["annex-iv"] = path

    return written


def _format_audit_summary(bundle: AuditBundle, written: dict[str, Path]) -> str:
    from mcpgov.models import AssessmentStatus, Severity

    sev_counts = Counter(f.severity for f in bundle.findings)
    status_counts = Counter(a.status for a in bundle.assessments)
    lines = [
        f"mcpgov audit complete: {bundle.target_path}",
        (
            f"  Artifacts: {len(bundle.artifacts)} | "
            f"Servers: {len(bundle.servers)} | "
            f"Client profiles: {len(bundle.client_profiles)} | "
            f"Flow edges: {len(bundle.flow_edges)} | "
            f"Findings: {len(bundle.findings)}"
        ),
        (
            f"  Severity: critical={sev_counts[Severity.CRITICAL]} "
            f"high={sev_counts[Severity.HIGH]} "
            f"medium={sev_counts[Severity.MEDIUM]} "
            f"low={sev_counts[Severity.LOW]} "
            f"info={sev_counts[Severity.INFO]}"
        ),
        (
            f"  Controls: open={status_counts[AssessmentStatus.OPEN]} "
            f"no_findings={status_counts[AssessmentStatus.NO_FINDINGS]} "
            f"needs_review={status_counts[AssessmentStatus.NEEDS_REVIEW]} "
            f"not_applicable={status_counts[AssessmentStatus.NOT_APPLICABLE]}"
        ),
    ]
    if written:
        lines.append("  Outputs:")
        for fmt, path in written.items():
            lines.append(f"    - {fmt}: {path}")
    return "\n".join(lines)


def _should_fail(bundle: AuditBundle, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _SEVERITY_ORDER[fail_on]
    return any(_SEVERITY_ORDER[f.severity.value] >= threshold for f in bundle.findings)


def _cmd_audit(args: argparse.Namespace) -> int:
    from mcpgov.analyze import analyze_bundle
    from mcpgov.export import (
        to_annex_iv_markdown,
        to_json,
        to_oscal_assessment_results,
        to_oscal_component_definition,
        to_sarif,
    )
    from mcpgov.ingest import collect_extended_inputs

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    try:
        raw_formats = args.format if args.format else (["all"] if args.out else ["json"])
        formats = _parse_formats(raw_formats)
        generated_at = _parse_generated_at(args.generated_at)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    ext = collect_extended_inputs(target)
    target_label = target.as_posix()
    bundle = analyze_bundle(
        target_label,
        ext.artifacts,
        ext.servers,
        generated_at=generated_at,
        client_profiles=ext.client_profiles,
        instruction_hints=ext.instruction_hints,
        tool_annotations=ext.tool_annotations,
        parse_errors=ext.parse_errors,
        skills=ext.skills,
        target_root=target,
    ).model_copy(update={"tool_version": __version__})

    if args.out:
        written = _write_outputs(bundle, Path(args.out), formats)
        if not args.quiet:
            print(_format_audit_summary(bundle, written))
    else:
        if len(formats) == 1:
            fmt = formats[0]
            if fmt == "json":
                print(_canonical_json_dumps(to_json(bundle)), end="")
            elif fmt == "sarif":
                print(_canonical_json_dumps(to_sarif(bundle)), end="")
            elif fmt == "oscal-ar":
                print(_canonical_json_dumps(to_oscal_assessment_results(bundle)), end="")
            elif fmt == "oscal-cd":
                print(_canonical_json_dumps(to_oscal_component_definition(bundle)), end="")
            elif fmt == "annex-iv":
                print(to_annex_iv_markdown(bundle))
        else:
            print(
                "error: multiple formats require --out <directory>",
                file=sys.stderr,
            )
            return 2

    if _should_fail(bundle, args.fail_on):
        return 1
    return 0


def _sha256_file(file_path: Path) -> tuple[str, int]:
    data = file_path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def _resolve_contained_artifact(base_root: Path, raw_path: str) -> tuple[Path | None, str | None]:
    """Validate an artifact relative path stays strictly within base_root without symlinks."""
    if not raw_path or "\x00" in raw_path:
        return None, f"Invalid artifact path: {raw_path!r}"
    if (
        raw_path.startswith(("/", "\\"))
        or _WIN_DRIVE_RE.match(raw_path)
        or Path(raw_path).is_absolute()
    ):
        return None, f"Absolute artifact path rejected: {raw_path}"

    raw_parts = re.split(r"[\\/]", raw_path)
    if any(part == ".." for part in raw_parts):
        return None, f"Path traversal ('..') rejected in artifact path: {raw_path}"

    parts = [part for part in raw_parts if part and part != "."]
    if not parts:
        return None, f"Empty artifact path rejected: {raw_path!r}"

    current = base_root
    for part in parts:
        current = current / part
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            return None, f"Symlink rejected in artifact path: {raw_path}"

    resolved = current.resolve(strict=False)
    if not resolved.is_relative_to(base_root):
        return None, f"Artifact path escapes target root: {raw_path}"

    return resolved, None


def _verify_sibling_exports(bundle: AuditBundle, bundle_file: Path) -> list[str]:
    errors: list[str] = []
    bundle_digests = {a.sha256 for a in bundle.artifacts}
    bundle_by_path = {a.path.replace("\\", "/"): a.sha256 for a in bundle.artifacts}
    parent = bundle_file.parent

    sarif_path = parent / "results.sarif.json"
    if sarif_path.is_file():
        try:
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid SARIF file {sarif_path}: {exc}")
        else:
            if (
                not isinstance(sarif, dict)
                or sarif.get("version") != "2.1.0"
                or not isinstance(sarif.get("runs"), list)
            ):
                errors.append(f"SARIF file {sarif_path} missing valid version 2.1.0 or runs[]")
            else:
                for run in sarif["runs"]:
                    if not isinstance(run, dict):
                        errors.append(f"SARIF file {sarif_path} contains non-object run entry")
                        continue

                    sarif_artifacts = run.get("artifacts", [])
                    if not isinstance(sarif_artifacts, list):
                        errors.append(f"SARIF file {sarif_path} has non-list run.artifacts")
                    else:
                        for art in sarif_artifacts:
                            if not isinstance(art, dict):
                                errors.append(
                                    f"SARIF file {sarif_path} contains non-object artifact entry"
                                )
                                continue
                            hashes = art.get("hashes")
                            sha = hashes.get("sha-256") if isinstance(hashes, dict) else None
                            loc = art.get("location")
                            uri = loc.get("uri") if isinstance(loc, dict) else None
                            if not isinstance(sha, str) or sha not in bundle_digests:
                                errors.append(
                                    f"SARIF artifact {uri or '<unknown>'} has SHA-256 not in "
                                    f"bundle: {sha}"
                                )
                            elif isinstance(uri, str):
                                norm_uri = uri.replace("\\", "/")
                                expected_sha = bundle_by_path.get(norm_uri)
                                if expected_sha is None or sha != expected_sha:
                                    errors.append(
                                        f"SARIF artifact {norm_uri} SHA-256 mismatch: "
                                        f"expected {expected_sha}, got {sha}"
                                    )

                    sarif_results = run.get("results", [])
                    if not isinstance(sarif_results, list):
                        errors.append(f"SARIF file {sarif_path} has non-list run.results")
                    else:
                        for result in sarif_results:
                            if not isinstance(result, dict):
                                continue
                            props = result.get("properties", {})
                            if not isinstance(props, dict):
                                continue
                            for prop_key in ("evidenceDigests", "evidence_digests"):
                                raw_digests = props.get(prop_key)
                                if raw_digests is None:
                                    continue
                                if not isinstance(raw_digests, list):
                                    errors.append(
                                        f"SARIF result has non-list {prop_key}: {raw_digests!r}"
                                    )
                                    continue
                                for digest in raw_digests:
                                    if not isinstance(digest, str) or digest not in bundle_digests:
                                        errors.append(
                                            f"SARIF result references unknown {prop_key} digest "
                                            f"not in bundle: {digest}"
                                        )

    oscal_ar_path = parent / "oscal-assessment-results.json"
    if oscal_ar_path.is_file():
        try:
            oscal_ar = json.loads(oscal_ar_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid OSCAL AR file {oscal_ar_path}: {exc}")
        else:
            ar_root = oscal_ar.get("assessment-results") if isinstance(oscal_ar, dict) else None
            if not isinstance(ar_root, dict):
                errors.append(f"OSCAL AR file {oscal_ar_path} missing assessment-results root")
            else:
                meta = ar_root.get("metadata", {})
                if not isinstance(meta, dict) or meta.get("oscal-version") != "1.1.2":
                    errors.append(f"OSCAL AR file {oscal_ar_path} has non-1.1.2 oscal-version")
                for res in ar_root.get("results", []):
                    if not isinstance(res, dict):
                        continue
                    for obs in res.get("observations", []):
                        if not isinstance(obs, dict):
                            continue
                        obs_props = obs.get("props", [])
                        if not isinstance(obs_props, list):
                            continue
                        obs_sha: str | None = None
                        obs_path: str | None = None
                        for prop in obs_props:
                            if not isinstance(prop, dict):
                                continue
                            if prop.get("name") == "sha256" and isinstance(prop.get("value"), str):
                                obs_sha = prop["value"]
                            elif prop.get("name") == "artifact-path" and isinstance(
                                prop.get("value"), str
                            ):
                                obs_path = prop["value"]
                        if obs_sha is not None:
                            if obs_sha not in bundle_digests:
                                errors.append(
                                    f"OSCAL AR observation references unknown sha256 not in "
                                    f"bundle: {obs_sha}"
                                )
                            elif obs_path is not None:
                                norm_obs_path = obs_path.replace("\\", "/")
                                expected_sha = bundle_by_path.get(norm_obs_path)
                                if expected_sha is None or obs_sha != expected_sha:
                                    errors.append(
                                        f"OSCAL AR observation sha256 mismatch for "
                                        f"{norm_obs_path}: expected {expected_sha}, got {obs_sha}"
                                    )

    oscal_cd_path = parent / "oscal-component-definition.json"
    if oscal_cd_path.is_file():
        try:
            oscal_cd = json.loads(oscal_cd_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid OSCAL CD file {oscal_cd_path}: {exc}")
        else:
            cd_root = oscal_cd.get("component-definition") if isinstance(oscal_cd, dict) else None
            if not isinstance(cd_root, dict):
                errors.append(f"OSCAL CD file {oscal_cd_path} missing component-definition root")
            else:
                meta = cd_root.get("metadata", {})
                if not isinstance(meta, dict) or meta.get("oscal-version") != "1.1.2":
                    errors.append(f"OSCAL CD file {oscal_cd_path} has non-1.1.2 oscal-version")
                props = meta.get("props", []) if isinstance(meta, dict) else []
                if not isinstance(props, list):
                    errors.append(f"OSCAL CD file {oscal_cd_path} has non-list metadata.props")
                else:
                    for prop in props:
                        if not isinstance(prop, dict):
                            continue
                        if prop.get("name") == "artifact-sha256":
                            val = prop.get("value")
                            remarks = prop.get("remarks")
                            if not isinstance(val, str) or val not in bundle_digests:
                                errors.append(
                                    f"OSCAL CD artifact-sha256 references unknown digest "
                                    f"not in bundle: {val}"
                                )
                            elif isinstance(remarks, str):
                                norm_rem = remarks.replace("\\", "/")
                                expected_sha = bundle_by_path.get(norm_rem)
                                if expected_sha is None or val != expected_sha:
                                    errors.append(
                                        f"OSCAL CD artifact-sha256 mismatch for {norm_rem}: "
                                        f"expected {expected_sha}, got {val}"
                                    )

    return errors


def _cmd_verify(args: argparse.Namespace) -> int:
    from pydantic import ValidationError

    from mcpgov.analyze import analyze_bundle
    from mcpgov.ingest import collect_extended_inputs
    from mcpgov.models import AssessmentStatus, AuditBundle
    from mcpgov.policy import verify_audit_jsonl_detailed

    bundle_path = Path(args.bundle)
    if bundle_path.is_dir():
        bundle_path = bundle_path / "bundle.json"

    if not bundle_path.is_file():
        print(f"error: file not found: {bundle_path}", file=sys.stderr)
        return 2

    pubkey_path: Path | None = Path(args.pubkey).expanduser() if args.pubkey is not None else None
    explicit_require_signatures = bool(args.require_signatures)
    allow_unsigned = bool(getattr(args, "allow_unsigned", False))
    output_format: str = args.format

    if bundle_path.suffix.lower() == ".jsonl":
        if explicit_require_signatures and allow_unsigned:
            print(
                "error: --require-signatures and --allow-unsigned cannot be used together",
                file=sys.stderr,
            )
            return 2
        require_signatures_arg: bool | None = (
            False if allow_unsigned else (True if explicit_require_signatures else None)
        )
        effective_require_signatures = (
            False
            if allow_unsigned
            else (True if explicit_require_signatures else pubkey_path is not None)
        )
        detail = verify_audit_jsonl_detailed(
            bundle_path,
            pubkey_path=pubkey_path,
            require_signatures=require_signatures_arg,
        )
        ok = bool(detail["valid"])
        audit_errors = [str(e) for e in detail["errors"]]
        total_entries = int(detail["total_entries"])
        signed_entries = int(detail["signed_entries"])
        verified_signatures = int(detail["verified_signatures"])
        key_id = detail.get("key_id")

        if output_format == "json":
            payload = {
                "target": str(bundle_path),
                "kind": "audit_jsonl",
                "valid": ok,
                "total_entries": total_entries,
                "signed_entries": signed_entries,
                "verified_signatures": verified_signatures,
                "key_id": key_id,
                "require_signatures": effective_require_signatures,
                "errors": audit_errors,
            }
            print(_canonical_json_dumps(payload), end="")
            return 0 if ok else 1

        if not ok:
            print(
                f"FAIL: audit log verification failed for {bundle_path} "
                f"({len(audit_errors)} error(s)):",
                file=sys.stderr,
            )
            for err in audit_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        if not args.quiet:
            if pubkey_path is not None:
                key_label = f", key_id={key_id}" if key_id else ""
                print(
                    f"OK: {bundle_path} verified: valid SHA-256 hash chain "
                    f"({total_entries} entries, "
                    f"verified_signatures={verified_signatures}/{total_entries}{key_label})"
                )
            elif signed_entries > 0:
                print(
                    f"OK: {bundle_path} verified: valid SHA-256 hash chain "
                    f"({total_entries} entries, signed_entries={signed_entries}, "
                    "verified_signatures=0 [pass --pubkey to verify])"
                )
            else:
                print(f"OK: {bundle_path} verified: valid SHA-256 hash chain")
        return 0

    if pubkey_path is not None or explicit_require_signatures or allow_unsigned:
        print(
            "error: --pubkey, --require-signatures, and --allow-unsigned are only supported "
            "for .jsonl audit logs",
            file=sys.stderr,
        )
        return 2

    try:
        raw_text = bundle_path.read_text(encoding="utf-8")
        bundle = AuditBundle.model_validate_json(raw_text)
    except (OSError, ValidationError, ValueError) as exc:
        if output_format == "json":
            print(
                _canonical_json_dumps(
                    {
                        "target": str(bundle_path),
                        "kind": "bundle",
                        "valid": False,
                        "errors": [f"bundle schema/referential integrity error: {exc}"],
                    }
                ),
                end="",
            )
            return 1
        print(f"FAIL: bundle schema/referential integrity error: {exc}", file=sys.stderr)
        return 1

    errors: list[str] = []

    if args.target is not None:
        target_root = Path(args.target)
        if not target_root.exists():
            print(f"error: target directory does not exist: {target_root}", file=sys.stderr)
            return 2
        resolved_target = target_root.resolve()
        base_root = (
            resolved_target.parent if resolved_target.is_file() else resolved_target
        ).resolve()

        for artifact in bundle.artifacts:
            candidate, path_err = _resolve_contained_artifact(base_root, artifact.path)
            if path_err is not None or candidate is None:
                errors.append(path_err or f"Unsafe artifact path rejected: {artifact.path}")
                continue
            if not candidate.is_file():
                errors.append(f"Missing artifact on disk: {artifact.path}")
                continue
            actual_sha, actual_size = _sha256_file(candidate)
            if actual_sha != artifact.sha256:
                errors.append(
                    f"SHA-256 mismatch for {artifact.path}: "
                    f"expected {artifact.sha256}, got {actual_sha}"
                )
            if actual_size != artifact.size_bytes:
                errors.append(
                    f"Size mismatch for {artifact.path}: "
                    f"expected {artifact.size_bytes} bytes, got {actual_size} bytes"
                )

        # Fail closed if unrecorded configs, manifests, instructions, or MCP sources exist on disk.
        disk_ext = collect_extended_inputs(resolved_target)
        recorded_paths = {a.path.replace("\\", "/") for a in bundle.artifacts}
        mcp_source_paths = {
            s.metadata["source_file"].replace("\\", "/")
            for s in disk_ext.servers
            if s.metadata.get("source_file")
        }
        mcp_source_paths.update(
            h.source_path.replace("\\", "/") for h in disk_ext.instruction_hints
        )
        mcp_source_paths.update(t.source_path.replace("\\", "/") for t in disk_ext.tool_annotations)
        for disk_art in disk_ext.artifacts:
            if disk_art.kind.value not in _VERIFIED_REQUIRED_KINDS:
                continue
            disk_rel = disk_art.path.replace("\\", "/")
            if disk_art.kind.value in _VERIFIED_SOURCE_KINDS and disk_rel not in mcp_source_paths:
                continue
            if disk_rel not in recorded_paths:
                errors.append(f"Unrecorded {disk_art.kind.value} on disk not in bundle: {disk_rel}")

        # Recompute analysis from disk artifacts and reject forged findings/servers/assessments.
        recomputed = analyze_bundle(
            target_path=bundle.target_path,
            artifacts=disk_ext.artifacts,
            servers=disk_ext.servers,
            client_profiles=disk_ext.client_profiles,
            instruction_hints=disk_ext.instruction_hints,
            tool_annotations=disk_ext.tool_annotations,
            parse_errors=disk_ext.parse_errors,
            skills=disk_ext.skills,
            target_root=base_root,
        )

        recorded_finding_counts = Counter(
            (f.rule_id, f.severity, f.server_name) for f in bundle.findings
        )
        recomputed_finding_counts = Counter(
            (f.rule_id, f.severity, f.server_name) for f in recomputed.findings
        )
        for key, recomp_count in sorted(
            recomputed_finding_counts.items(),
            key=lambda kv: (kv[0][0], kv[0][1].value, kv[0][2] or ""),
        ):
            rec_count = recorded_finding_counts.get(key, 0)
            if rec_count < recomp_count:
                rule_id, severity, server_name = key
                srv_label = f" server={server_name}" if server_name else ""
                errors.append(
                    f"Recomputed finding missing from bundle: {rule_id} "
                    f"(severity={severity.value}{srv_label}; "
                    f"expected {recomp_count}, found {rec_count})"
                )

        recorded_server_names = {s.name for s in bundle.servers}
        for srv in recomputed.servers:
            if srv.name not in recorded_server_names:
                errors.append(f"Recomputed MCP server missing from bundle: {srv.name}")

        recorded_assessments = {a.control.control_id: a.status for a in bundle.assessments}
        for recomp_a in recomputed.assessments:
            cid = recomp_a.control.control_id
            rec_status = recorded_assessments.get(cid)
            if recomp_a.status is AssessmentStatus.OPEN:
                if rec_status is None:
                    errors.append(f"Recomputed open control missing from bundle: {cid}")
                elif rec_status is not AssessmentStatus.OPEN:
                    errors.append(
                        f"Forged control assessment for {cid}: "
                        f"recomputed open, bundle claims {rec_status.value}"
                    )
            elif (
                recomp_a.status is not AssessmentStatus.NO_FINDINGS
                and rec_status is AssessmentStatus.NO_FINDINGS
            ):
                errors.append(
                    f"Forged control assessment for {cid}: "
                    f"recomputed {recomp_a.status.value}, bundle claims no_findings"
                )

    errors.extend(_verify_sibling_exports(bundle, bundle_path))

    if output_format == "json":
        print(
            _canonical_json_dumps(
                {
                    "target": str(bundle_path),
                    "kind": "bundle",
                    "valid": len(errors) == 0,
                    "artifacts": len(bundle.artifacts),
                    "servers": len(bundle.servers),
                    "findings": len(bundle.findings),
                    "assessments": len(bundle.assessments),
                    "errors": errors,
                }
            ),
            end="",
        )
        return 0 if not errors else 1

    if errors:
        print(
            f"FAIL: verification failed for {bundle_path} ({len(errors)} error(s)):",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if not args.quiet:
        checked_disk = (
            f" (verified {len(bundle.artifacts)} on-disk SHA-256 digests)" if args.target else ""
        )
        print(
            f"OK: {bundle_path} verified: "
            f"{len(bundle.artifacts)} artifacts, {len(bundle.servers)} servers, "
            f"{len(bundle.findings)} findings, {len(bundle.assessments)} assessments{checked_disk}"
        )
    return 0


def _sanitize_mermaid_id(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)


def _render_mermaid_graph(bundle: AuditBundle) -> str:
    lines = ["flowchart LR"]
    for server in bundle.servers:
        node_id = _sanitize_mermaid_id(server.name)
        caps = ", ".join(sorted(c.value for c in server.capabilities)) or "none"
        label = f"{server.name}\\n[{caps}]"
        lines.append(f'    {node_id}["{label}"]')
    for edge in bundle.flow_edges:
        src_id = _sanitize_mermaid_id(edge.src_server)
        dst_id = _sanitize_mermaid_id(edge.dst_server)
        caps = ", ".join(sorted(c.value for c in edge.capabilities))
        lines.append(f'    {src_id} -->|"{edge.risk_class.value}: {caps}"| {dst_id}')
    return "\n".join(lines)


def _cmd_graph(args: argparse.Namespace) -> int:
    from mcpgov.analyze import analyze_bundle
    from mcpgov.ingest import collect_extended_inputs

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    ext = collect_extended_inputs(target)
    bundle = analyze_bundle(
        target.as_posix(),
        ext.artifacts,
        ext.servers,
        client_profiles=ext.client_profiles,
        instruction_hints=ext.instruction_hints,
        tool_annotations=ext.tool_annotations,
        parse_errors=ext.parse_errors,
        skills=ext.skills,
        target_root=target,
    ).model_copy(update={"tool_version": __version__})

    if args.format == "json":
        payload = {
            "servers": [
                {
                    "name": s.name,
                    "capabilities": sorted(c.value for c in s.capabilities),
                    "transport": s.transport.value,
                    "pinned": s.pinned,
                }
                for s in bundle.servers
            ],
            "flow_edges": [
                {
                    "src_server": e.src_server,
                    "dst_server": e.dst_server,
                    "capabilities": sorted(c.value for c in e.capabilities),
                    "risk_class": e.risk_class.value,
                    "rationale": e.rationale,
                }
                for e in bundle.flow_edges
            ],
        }
        print(_canonical_json_dumps(payload), end="")
    else:
        print(_render_mermaid_graph(bundle))
    return 0


def _extract_raw_stdio_commands(
    target: Path,
    servers: Sequence[McpServerSpec],
) -> dict[str, list[str]]:
    """Read unredacted stdio command+args directly from local config files in memory for --probe."""
    base_dir = (target.parent if target.is_file() else target).resolve()
    parsed_sections: dict[str, Mapping[str, Any] | None] = {}
    raw_cmds: dict[str, list[str]] = {}

    def _load_section(config_rel: str) -> Mapping[str, Any] | None:
        if config_rel in parsed_sections:
            return parsed_sections[config_rel]
        cfg_path = (base_dir / config_rel).resolve()
        if not cfg_path.is_relative_to(base_dir) or not cfg_path.is_file():
            parsed_sections[config_rel] = None
            return None
        try:
            raw_text = cfg_path.read_text(encoding="utf-8", errors="replace")
            data: Any = (
                tomllib.loads(raw_text)
                if cfg_path.suffix.lower() == ".toml"
                else loads_jsonc(raw_text)
            )
        except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError):
            parsed_sections[config_rel] = None
            return None
        if not isinstance(data, Mapping):
            parsed_sections[config_rel] = None
            return None

        name_lower = cfg_path.name.lower()
        rel_lower = config_rel.replace("\\", "/").lower()
        if cfg_path.suffix.lower() == ".toml":
            keys: tuple[str, ...] = ("mcp_servers", "mcpServers")
        elif name_lower in {"opencode.json", "opencode.jsonc"}:
            keys = ("mcp", "mcpServers")
        elif name_lower == "openclaw.json" or rel_lower.endswith(
            (".openclaw/openclaw.json", ".openclaw/mcp.json")
        ):
            mcp_obj = data.get("mcp")
            nested_servers = mcp_obj.get("servers") if isinstance(mcp_obj, Mapping) else None
            if isinstance(nested_servers, Mapping):
                parsed_sections[config_rel] = nested_servers
                return nested_servers
            keys = ("mcpServers", "servers")
        elif rel_lower.endswith(".zed/settings.json"):
            keys = ("context_servers", "mcpServers")
        elif rel_lower.endswith(
            (".vscode/mcp.json", ".github/mcp.json", ".github/copilot-mcp.json")
        ):
            keys = ("servers", "mcpServers")
        else:
            keys = ("mcpServers", "servers", "context_servers")

        section: Mapping[str, Any] | None = None
        for key in keys:
            val = data.get(key)
            if isinstance(val, Mapping):
                section = val
                break
        parsed_sections[config_rel] = section
        return section

    for srv in sorted(servers, key=lambda s: (s.name, s.loc)):
        if srv.name in raw_cmds:
            continue
        if srv.transport.value != "stdio" or not srv.command:
            continue
        config_rel = srv.metadata.get("config_file")
        if not config_rel:
            continue
        section = _load_section(config_rel)
        if section is None:
            continue
        srv_cfg = section.get(srv.name)
        if srv_cfg is None:
            for k, v in section.items():
                if isinstance(k, str) and k.strip() == srv.name:
                    srv_cfg = v
                    break
        if not isinstance(srv_cfg, Mapping):
            continue

        raw_command: str | None = None
        raw_args: list[str] = []
        raw_cmd_field = srv_cfg.get("command")
        if isinstance(raw_cmd_field, list):
            items = [str(item) for item in raw_cmd_field if item is not None]
            if items:
                raw_command = items[0]
                raw_args.extend(items[1:])
        elif isinstance(raw_cmd_field, Mapping):
            cmd_path = raw_cmd_field.get("path")
            if isinstance(cmd_path, str) and cmd_path.strip():
                raw_command = cmd_path.strip()
            cmd_args = raw_cmd_field.get("args")
            if isinstance(cmd_args, list):
                raw_args.extend(str(item) for item in cmd_args if item is not None)
        elif isinstance(raw_cmd_field, str) and raw_cmd_field.strip():
            raw_command = raw_cmd_field.strip()

        extra_args = srv_cfg.get("args")
        if isinstance(extra_args, list):
            raw_args.extend(str(item) for item in extra_args if item is not None)

        if raw_command:
            raw_cmds[srv.name] = [raw_command, *raw_args]

    return raw_cmds


def _cmd_lock(args: argparse.Namespace) -> int:
    from mcpgov.ingest import collect_extended_inputs
    from mcpgov.lock import (
        LockfileError,
        ProbeError,
        build_lockfile,
        load_lockfile,
        verify_lockfile_integrity,
        write_lockfile,
    )

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be positive", file=sys.stderr)
        return 2

    base_dir = (target.parent if target.is_file() else target).resolve()
    output_path = Path(args.output) if args.output is not None else base_dir / "mcpgov.lock.json"

    try:
        allow_env = _parse_allow_env(args.allow_env)
        snapshots = _parse_tools_snapshots(args.tools_snapshot)
    except (ValueError, LockfileError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    existing_lock: dict[str, Any] | None = None
    if output_path.is_file() and not args.probe:
        try:
            loaded = load_lockfile(output_path)
            if verify_lockfile_integrity(loaded)[0]:
                existing_lock = loaded
        except LockfileError:
            existing_lock = None

    ext = collect_extended_inputs(target)
    probe_commands = _extract_raw_stdio_commands(target, ext.servers) if args.probe else None
    try:
        lock_data = build_lockfile(
            ext.servers,
            ext.client_profiles,
            existing_lock=existing_lock,
            tools_snapshots=snapshots or None,
            probe=args.probe,
            allow_env=allow_env,
            probe_cwd=base_dir,
            probe_timeout_sec=args.timeout,
            probe_commands=probe_commands,
            tool_version=__version__,
        )
        write_lockfile(lock_data, output_path)
    except (LockfileError, ProbeError, OSError, ValueError) as exc:
        print(f"error: failed to build lockfile: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        servers_map = lock_data["servers"]
        tools_captured_total = sum(len(s.get("tools", {})) for s in servers_map.values())
        servers_with_tools = sum(1 for s in servers_map.values() if s.get("tools_captured"))
        print(
            f"mcpgov lock complete: {output_path}\n"
            f"  Servers locked: {len(servers_map)} "
            f"(tools captured: {tools_captured_total} across {servers_with_tools} server(s))\n"
            f"  Client profiles locked: {len(lock_data['client_profiles'])}\n"
            f"  lockfile_sha256: {lock_data['lockfile_sha256']}"
        )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    from mcpgov.ingest import collect_extended_inputs
    from mcpgov.lock import (
        LockfileError,
        ProbeError,
        build_lockfile,
        diff_lockfiles,
        format_diff_json,
        format_diff_sarif,
        format_diff_text,
        load_lockfile,
        verify_lockfile_integrity,
    )

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be positive", file=sys.stderr)
        return 2

    base_dir = (target.parent if target.is_file() else target).resolve()
    lockfile_path = (
        Path(args.lockfile) if args.lockfile is not None else base_dir / "mcpgov.lock.json"
    )
    if not lockfile_path.is_file():
        print(f"error: lockfile not found: {lockfile_path}", file=sys.stderr)
        return 2

    try:
        locked_data = load_lockfile(lockfile_path)
    except LockfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    ok, integrity_err = verify_lockfile_integrity(locked_data)
    if not ok:
        print(
            f"error: lockfile integrity check failed for {lockfile_path}: {integrity_err}",
            file=sys.stderr,
        )
        return 2

    try:
        allow_env = _parse_allow_env(args.allow_env)
        snapshots = _parse_tools_snapshots(args.tools_snapshot)
    except (ValueError, LockfileError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    ext = collect_extended_inputs(target)
    probe_commands = _extract_raw_stdio_commands(target, ext.servers) if args.probe else None
    try:
        current_data = build_lockfile(
            ext.servers,
            ext.client_profiles,
            existing_lock=locked_data,
            tools_snapshots=snapshots or None,
            probe=args.probe,
            allow_env=allow_env,
            probe_cwd=base_dir,
            probe_timeout_sec=args.timeout,
            probe_commands=probe_commands,
            tool_version=__version__,
        )
    except (LockfileError, ProbeError, OSError, ValueError) as exc:
        print(f"error: failed to capture current MCP snapshot: {exc}", file=sys.stderr)
        return 2

    report = diff_lockfiles(locked_data, current_data, allow_narrowing=args.allow_narrowing)

    if args.format == "json":
        print(format_diff_json(report), end="")
    elif args.format == "sarif":
        print(format_diff_sarif(report, lockfile_path=lockfile_path.as_posix()), end="")
    else:
        print(format_diff_text(report), end="")

    return 1 if report.should_fail else 0


def _cmd_init_policy(args: argparse.Namespace) -> int:
    from mcpgov.ingest import collect_extended_inputs
    from mcpgov.policy import init_policy

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    base_dir = target.parent if target.is_file() else target
    output_path = Path(args.output) if args.output is not None else base_dir / "mcpgov.yaml"

    if output_path.exists() and not args.force:
        print(
            f"error: policy file already exists (pass --force to overwrite): {output_path}",
            file=sys.stderr,
        )
        return 2

    ext = collect_extended_inputs(target)
    policy_text = init_policy(base_dir, ext.servers)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(policy_text, encoding="utf-8", newline="\n")
    except OSError as exc:
        print(f"error: failed to write policy file {output_path}: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"mcpgov policy initialized: {output_path} ({len(ext.servers)} server(s))")
    return 0


def _cmd_harden(args: argparse.Namespace) -> int:
    from mcpgov.policy import harden_workspace as _default_harden_workspace

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    clients = _parse_harden_clients(args.client)
    extra_configs = tuple(Path(p) for p in (getattr(args, "extra_mcp_config", None) or ()))
    harden_fn: Callable[..., list[HardenChange]] = globals().get(
        "harden_workspace", _default_harden_workspace
    )
    harden_kwargs: dict[str, Any] = {
        "clients": clients,
        "policy_path": args.policy,
        "wrap_stdio": args.wrap,
        "write": args.write,
    }
    if extra_configs:
        harden_kwargs["extra_mcp_configs"] = extra_configs
    try:
        changes = harden_fn(target, **harden_kwargs)
    except (ValueError, TypeError, OSError) as exc:
        print(f"error: harden failed: {exc}", file=sys.stderr)
        return 2

    changed_count = 0
    for change in changes:
        if not change.changed:
            print(f"[UNCHANGED] {change.path}: {change.summary}")
            continue
        changed_count += 1
        if change.applied:
            print(f"[WRITTEN] {change.path}: {change.summary}")
        else:
            print(f"[DRY-RUN] {change.path}: {change.summary}")
            if change.diff:
                print(change.diff, end="" if change.diff.endswith("\n") else "\n")

    if not args.write and changed_count > 0:
        print(f"Dry-run only. Re-run with --write to apply {changed_count} change(s).")
    return 0


def _cmd_tighten(args: argparse.Namespace) -> int:
    from mcpgov.policy import tighten_policy

    policy_path = Path(args.policy)
    audit_log_path = Path(args.audit_log)
    if not policy_path.is_file():
        print(f"error: policy file not found: {policy_path}", file=sys.stderr)
        return 2
    if not audit_log_path.is_file():
        print(f"error: audit log not found: {audit_log_path}", file=sys.stderr)
        return 2

    try:
        diff_text, unused_by_server = tighten_policy(
            policy_path=policy_path,
            audit_log_path=audit_log_path,
            write=args.write,
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: tighten failed: {exc}", file=sys.stderr)
        return 2

    if unused_by_server:
        mode_label = "applied" if args.write else "dry-run"
        print(f"mcpgov tighten ({mode_label}): {policy_path}")
        for srv_name, removed_tools in sorted(unused_by_server.items()):
            joined = ", ".join(removed_tools)
            print(f"  {srv_name}: shrunk {len(removed_tools)} unused tool(s): {joined}")
    elif not diff_text:
        print(f"mcpgov tighten: no changes needed for {policy_path}")

    if diff_text:
        print(diff_text, end="" if diff_text.endswith("\n") else "\n")
        if not args.write:
            print("Dry-run only. Re-run with --write to apply tightened policy.")
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    policy_path = Path(args.policy)
    if not policy_path.is_file():
        print(f"error: policy file not found: {policy_path}", file=sys.stderr)
        return 2

    cmd = list(args.wrapped_command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("error: wrap requires a server command after '--'", file=sys.stderr)
        return 2

    lockfile_path: Path | None = None
    if args.lockfile is not None:
        lockfile_path = Path(args.lockfile)
        if not lockfile_path.is_file():
            print(f"error: lockfile not found: {lockfile_path}", file=sys.stderr)
            return 2

    workspace_root: Path | None = None
    if args.workspace is not None:
        workspace_root = Path(args.workspace)
        if not workspace_root.exists():
            print(f"error: workspace directory does not exist: {workspace_root}", file=sys.stderr)
            return 2

    vault_path: Path | None = Path(args.vault) if args.vault is not None else None
    taint_state_path: Path | None = Path(args.taint_state) if args.taint_state is not None else None
    signing_key_path: Path | None = Path(args.signing_key) if args.signing_key is not None else None

    try:
        return run_wrap(
            policy_path=policy_path,
            server_name=args.server,
            command=cmd,
            lockfile_path=lockfile_path,
            workspace_root=workspace_root,
            vault_path=vault_path,
            taint_state_path=taint_state_path,
            signing_key_path=signing_key_path,
        )
    except (ValueError, FileNotFoundError, OSError) as exc:
        print(f"error: wrap failed: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        if type(exc).__name__ == "SigningError":
            print(f"error: wrap failed: {exc}", file=sys.stderr)
            return 2
        raise


def _cmd_doctor(args: argparse.Namespace) -> int:
    from mcpgov.doctor import format_doctor_json, format_doctor_text, run_doctor

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2
    if args.fail_below is not None and not (0 <= args.fail_below <= 100):
        print("error: --fail-below must be an integer between 0 and 100", file=sys.stderr)
        return 2

    report = run_doctor(target)
    if args.format == "json":
        print(format_doctor_json(report))
    else:
        print(format_doctor_text(report, verbose=args.verbose), end="")

    if args.fail_below is not None and report.score is not None and report.score < args.fail_below:
        return 1
    return 0


def _cmd_setup(args: argparse.Namespace) -> int:
    from mcpgov.lock import LockfileError, ProbeError
    from mcpgov.ux import (
        SetupConfirmationRequiredError,
        format_setup_json,
        format_setup_text,
        run_setup,
    )

    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    clients_arg: str | Sequence[str] = args.client if args.client else "auto"
    extra_configs = tuple(Path(p) for p in (getattr(args, "extra_mcp_config", None) or ()))
    setup_kwargs: dict[str, Any] = {
        "dry_run": args.dry_run,
        "yes": args.yes,
        "clients": clients_arg,
        "wrap_stdio": not args.no_wrap,
        "probe": args.probe,
        "force": args.force,
    }
    if extra_configs:
        setup_kwargs["extra_mcp_configs"] = extra_configs
    try:
        report = run_setup(target, **setup_kwargs)
    except SetupConfirmationRequiredError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, FileNotFoundError, LockfileError, ProbeError, OSError) as exc:
        print(f"error: setup failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(format_setup_json(report), end="")
    else:
        print(format_setup_text(report), end="")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    from mcpgov.ux import format_demo_json, format_demo_text, run_demo

    try:
        report = run_demo(keep_temp=args.keep_temp)
    except (RuntimeError, OSError, ValueError) as exc:
        print(f"error: demo failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(format_demo_json(report), end="")
    else:
        print(format_demo_text(report), end="")

    if report.all_neutralized and report.audit_chain_valid and not report.secret_leaked:
        return 0
    return 1


def _prompt_new_passphrase() -> str:
    env_pass = os.environ.get(ENV_VAULT_PASSPHRASE)
    if env_pass:
        return env_pass
    if not (sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty()):
        raise ValueError(
            f"Passphrase mode requires {ENV_VAULT_PASSPHRASE} or an interactive terminal."
        )
    first = getpass.getpass("Vault passphrase: ")
    second = getpass.getpass("Confirm vault passphrase: ")
    if not first:
        raise ValueError("Vault passphrase must not be empty.")
    if first != second:
        raise ValueError("Vault passphrases did not match.")
    return first


def _vault_has_passphrase_slot(vault_path: Path) -> bool:
    try:
        doc = json.loads(vault_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(doc, dict):
        return False
    slots = doc.get("key_slots")
    return isinstance(slots, list) and any(
        isinstance(s, dict) and s.get("slot_type") == "passphrase" for s in slots
    )


def _can_prompt_vault_passphrase(vault_path: Path, *, allow_stdin: bool = True) -> bool:
    return (
        allow_stdin
        and not os.environ.get(ENV_VAULT_PASSPHRASE)
        and sys.stdin is not None
        and hasattr(sys.stdin, "isatty")
        and sys.stdin.isatty()
        and _vault_has_passphrase_slot(vault_path)
    )


def _cmd_vault_init(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    key_dir = Path(args.key_dir) if args.key_dir is not None else None
    mode_map = {
        "auto": "auto",
        "local": "local",
        "dpapi": "dpapi",
        "passphrase": "passphrase",
        "env-key": "env_key",
    }
    mode = mode_map[args.mode]

    passphrase: str | None = None
    try:
        if mode == "passphrase":
            passphrase = _prompt_new_passphrase()
        res = init_vault(
            vault_path,
            mode=mode,
            passphrase=passphrase,
            key_dir=key_dir,
            force=args.force,
        )
    except (FileExistsError, ValueError, VaultError, OSError) as exc:
        print(f"error: vault init failed: {exc}", file=sys.stderr)
        return 2
    finally:
        passphrase = None

    slot_str = ", ".join(res.get("slot_types", ()))
    print(f"Initialized encrypted vault: {vault_path} (slots: {slot_str})")
    if "env_key" in res:
        print(f"MCPGOV_VAULT_KEY={res['env_key']}")
        print(
            "Save this key in your environment or secret manager; "
            "it is NOT stored inside the vault file.",
            file=sys.stderr,
        )
    return 0


def _cmd_vault_set(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    key_dir = Path(args.key_dir) if args.key_dir is not None else None
    try:
        validate_secret_name(args.name)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not vault_path.is_file():
        print(
            f"error: vault file not found: {vault_path} (run 'mcpgov vault init' first)",
            file=sys.stderr,
        )
        return 2

    secret_val: str | None = None
    try:
        if args.stdin:
            secret_val = sys.stdin.read().rstrip("\r\n")
        else:
            secret_val = getpass.getpass(f"Secret value for {args.name}: ")
    except (EOFError, KeyboardInterrupt):
        print("error: secret entry cancelled.", file=sys.stderr)
        return 2

    if not secret_val:
        print("error: secret value must not be empty.", file=sys.stderr)
        return 2

    scope: dict[str, Any] = {
        "allowed_env_servers": list(args.allow_env_server),
        "allowed_calls": list(args.allow_call),
        "url_allow_domains": list(args.allow_domain),
        "allow_in_url_query": bool(args.allow_in_url_query),
        "allow_dangerous_sink": bool(args.allow_dangerous_sink),
    }

    try:
        try:
            meta = set_secret(
                vault_path,
                args.name,
                secret_val,
                scope=scope,
                key_dir=key_dir,
            )
        except VaultLockedError:
            if _can_prompt_vault_passphrase(vault_path, allow_stdin=not args.stdin):
                pw: str | None = None
                try:
                    pw = getpass.getpass("Vault passphrase: ")
                    meta = set_secret(
                        vault_path,
                        args.name,
                        secret_val,
                        scope=scope,
                        passphrase=pw,
                        key_dir=key_dir,
                    )
                finally:
                    pw = None
            else:
                raise
    except (EOFError, KeyboardInterrupt):
        print("error: vault set cancelled.", file=sys.stderr)
        return 2
    except (ValueError, VaultError, OSError) as exc:
        print(f"error: vault set failed: {exc}", file=sys.stderr)
        return 2
    finally:
        secret_val = None

    print(
        f"Stored secret '{meta['name']}' in {vault_path} (handle: mcpgov://secret/{meta['name']})"
    )
    return 0


def _cmd_vault_list(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    if not vault_path.is_file():
        print(f"error: vault file not found: {vault_path}", file=sys.stderr)
        return 2
    try:
        items = list_secrets(vault_path)
    except (VaultError, OSError) as exc:
        print(f"error: vault list failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(_canonical_json_dumps({"vault": str(vault_path), "secrets": items}), end="")
        return 0

    print(f"mcpgov vault ({vault_path}): {len(items)} secret(s) (metadata only)")
    for item in items:
        scope = item.get("scope") or {}
        env_srvs = ", ".join(scope.get("allowed_env_servers") or ()) or "-"
        calls = ", ".join(scope.get("allowed_calls") or ()) or "-"
        domains = ", ".join(scope.get("url_allow_domains") or ()) or "-"
        print(f"  - mcpgov://secret/{item['name']}")
        print(
            f"      env_servers=[{env_srvs}] | calls=[{calls}] | "
            f"domains=[{domains}] | updated={item.get('updated_at', '')}"
        )
    return 0


def _cmd_vault_remove(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    key_dir = Path(args.key_dir) if args.key_dir is not None else None
    if not vault_path.is_file():
        print(f"error: vault file not found: {vault_path}", file=sys.stderr)
        return 2
    try:
        try:
            removed = remove_secret(vault_path, args.name, key_dir=key_dir)
        except VaultLockedError:
            if _can_prompt_vault_passphrase(vault_path):
                pw: str | None = None
                try:
                    pw = getpass.getpass("Vault passphrase: ")
                    removed = remove_secret(
                        vault_path,
                        args.name,
                        passphrase=pw,
                        key_dir=key_dir,
                    )
                finally:
                    pw = None
            else:
                raise
    except (EOFError, KeyboardInterrupt):
        print("error: vault remove cancelled.", file=sys.stderr)
        return 2
    except (ValueError, VaultError, OSError) as exc:
        print(f"error: vault remove failed: {exc}", file=sys.stderr)
        return 2
    if not removed:
        print(f"Secret '{args.name}' not found in {vault_path}", file=sys.stderr)
        return 1
    print(f"Removed secret '{args.name}' from {vault_path}")
    return 0


def _cmd_vault_verify(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault)
    key_dir = Path(args.key_dir) if args.key_dir is not None else None
    if not vault_path.is_file():
        print(f"error: vault file not found: {vault_path}", file=sys.stderr)
        return 2
    try:
        try:
            ok, verified_count, errors = verify_vault(vault_path, key_dir=key_dir)
            locked_error = not ok and any("VaultLockedError" in err for err in errors)
        except VaultLockedError:
            ok, verified_count, errors = False, 0, ["VaultLockedError"]
            locked_error = True

        if locked_error and _can_prompt_vault_passphrase(vault_path):
            pw: str | None = None
            try:
                pw = getpass.getpass("Vault passphrase: ")
                ok, verified_count, errors = verify_vault(
                    vault_path,
                    passphrase=pw,
                    key_dir=key_dir,
                )
            finally:
                pw = None
    except (EOFError, KeyboardInterrupt):
        print("error: vault verify cancelled.", file=sys.stderr)
        return 2
    except (VaultError, OSError) as exc:
        print(f"error: vault verify failed: {exc}", file=sys.stderr)
        return 2
    if not ok:
        print(
            f"FAIL: vault verification failed for {vault_path} ({len(errors)} error(s)):",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"OK: vault {vault_path} verified ({verified_count} secret(s) authenticated)")
    return 0


def _resolve_taint_paths(
    target_arg: str,
    state_file_arg: str | None,
    audit_log_arg: str | None = None,
) -> tuple[Path, Path, Path | None]:
    target = Path(target_arg)
    base_dir = (target.parent if target.is_file() else target).resolve()

    policy_dict: dict[str, Any] | None = None
    policy_path = base_dir / "mcpgov.yaml"
    if policy_path.is_file():
        try:
            policy_dict = load_policy_dict(policy_path)
        except Exception:
            policy_dict = None

    if state_file_arg is not None:
        state_path = Path(state_file_arg)
    else:
        taint_cfg = policy_dict.get("taint") if isinstance(policy_dict, dict) else None
        rel_state = (
            str(taint_cfg.get("state_file") or DEFAULT_TAINT_STATE_REL_PATH)
            if isinstance(taint_cfg, Mapping)
            else DEFAULT_TAINT_STATE_REL_PATH
        )
        sp = Path(rel_state)
        state_path = sp if sp.is_absolute() else (base_dir / sp)

    audit_path: Path | None = None
    if audit_log_arg is not None:
        audit_path = Path(audit_log_arg) if audit_log_arg.strip() else None
    elif isinstance(policy_dict, dict) and "audit_log" in policy_dict:
        raw_audit = policy_dict["audit_log"]
        if raw_audit is None or (isinstance(raw_audit, str) and not raw_audit.strip()):
            audit_path = None
        elif isinstance(raw_audit, str):
            cfg_path = Path(raw_audit.strip())
            audit_path = cfg_path if cfg_path.is_absolute() else base_dir / cfg_path
        else:
            audit_path = base_dir / ".mcpgov" / "audit.jsonl"
    else:
        audit_path = base_dir / ".mcpgov" / "audit.jsonl"

    return base_dir, state_path, audit_path


def _cmd_taint_status(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if args.state_file is None and not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    _, state_path, _ = _resolve_taint_paths(args.target, args.state_file)
    status = get_taint_status(state_path)

    if args.format == "json":
        print(_canonical_json_dumps(status), end="")
    else:
        labels = status["active_labels"]
        blocked = status["blocked_classes"]
        labels_str = ", ".join(labels) if labels else "none"
        blocked_str = ", ".join(blocked) if blocked else "none"
        print(f"mcpgov taint status: {status['state_path']}")
        print(f"  Integrity: {status['integrity']} | Active taints: [{labels_str}]")
        print(f"  Blocked tool classes: [{blocked_str}]")
        if status.get("corrupt_reason"):
            print(f"  Corrupt detail: {status['corrupt_reason']}")
        for label, entry in sorted((status.get("active_taints") or {}).items()):
            print(
                f"  - {label}: source={entry['source_server']}:{entry['source_tool']} | "
                f"remaining={entry['remaining_seconds']:.1f}s | reason={entry['reason']}"
            )
    return 0 if status["integrity"] == "ok" else 1


def _taint_reset_signing_key(base_dir: Path, audit_path: Path, explicit: str | None) -> Path | None:
    """Return the key that signs the audit log, so that the reset does not break its chain.

    An unsigned record inside a signed log looks like tampering to ``verify`` and ``doctor``.
    """
    from mcpgov.signing import (
        DEFAULT_SIGNING_KEY_NAME,
        SigningError,
        default_signing_key_dir,
        load_private_key,
    )
    from mcpgov.wrap import resolve_signing_key_path

    policy_path = base_dir / "mcpgov.yaml"
    signing_cfg: dict[str, Any] = {"enabled": False}
    if policy_path.is_file():
        try:
            signing_cfg = load_policy_dict(policy_path)["signing"]
        except Exception as exc:
            raise ValueError(f"cannot read {policy_path}: {exc}") from exc
    key_path = resolve_signing_key_path(
        signing_cfg, base_dir, Path(explicit) if explicit is not None else None
    )
    log_key_id: str | None = None
    if audit_path.is_file():
        with audit_path.open("rb") as fh:
            fh.seek(max(0, audit_path.stat().st_size - 1_048_576))
            tail = fh.read().splitlines()
        for line in reversed(tail):
            try:
                last = json.loads(line)
            except ValueError:  # empty, or cut in the middle
                continue
            if isinstance(last, dict) and "ed25519_sig" in last:
                log_key_id = str(last.get("key_id"))
            break
    if key_path is None and log_key_id is None:
        return None
    if key_path is None:
        key_path = default_signing_key_dir() / f"{DEFAULT_SIGNING_KEY_NAME}.pem"
    try:
        _, key_id = load_private_key(key_path)
    except (SigningError, OSError, ValueError) as exc:
        raise ValueError(
            f"the audit log is signed and its key could not be read ({exc}). "
            "Pass --signing-key with the key that signs it"
        ) from exc
    if log_key_id is not None and key_id != log_key_id:
        raise ValueError(
            f"the audit log is signed with key {log_key_id}, not with {key_id}. "
            "Pass --signing-key with the key that signs it"
        )
    return key_path


def _cmd_taint_reset(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if args.state_file is None and not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    base_dir, state_path, audit_path = _resolve_taint_paths(
        args.target, args.state_file, args.audit_log
    )
    signing_key: Path | None = None
    if audit_path is not None:
        try:
            signing_key = _taint_reset_signing_key(base_dir, audit_path, args.signing_key)
        except (OSError, ValueError) as exc:
            print(f"error: taint reset refused: {exc}", file=sys.stderr)
            return 2
    try:
        removed = reset_taint_state(state_path)
    except (OSError, TimeoutError) as exc:
        print(f"error: taint reset failed: {exc}", file=sys.stderr)
        return 2

    audit_logged = False
    if audit_path is not None:
        writer: _AuditChainWriter | None = None
        try:
            writer = _AuditChainWriter(audit_path, "operator", signing_key_path=signing_key)
            writer.log(
                event="taint_reset",
                decision="reset",
                method="mcpgov.taint",
                tool="reset",
                rule="operator_taint_reset",
                reason=(
                    f"Operator reset session taint state ({state_path.name}; "
                    f"removed={'true' if removed else 'false'})"
                ),
                severity="MEDIUM",
            )
            audit_logged = True
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            print(
                f"warning: taint state reset, but failed to append to audit log "
                f"{audit_path}: {exc}",
                file=sys.stderr,
            )
        finally:
            if writer is not None:
                writer.close()

    state_msg = "cleared" if removed else "already clean"
    audit_suffix = f" (recorded taint_reset in {audit_path})" if audit_logged else ""
    print(f"mcpgov taint reset: {state_path} ({state_msg}){audit_suffix}")
    return 0


def _cmd_taint_mark(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if args.state_file is None and not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2
    if args.ttl <= 0:
        print("error: --ttl must be a positive number of seconds", file=sys.stderr)
        return 2

    _, state_path, _ = _resolve_taint_paths(args.target, args.state_file)
    try:
        status = mark_taint_state(
            state_path,
            args.label,
            ttl_seconds=args.ttl,
            reason=args.reason,
        )
    except (ValueError, OSError, TimeoutError) as exc:
        print(f"error: taint mark failed: {exc}", file=sys.stderr)
        return 2

    labels_str = ", ".join(status["active_labels"]) or "none"
    blocked_str = ", ".join(status["blocked_classes"]) or "none"
    print(
        f"Marked {args.label.upper()} in {state_path} (ttl={args.ttl:g}s) | "
        f"active=[{labels_str}] | blocked=[{blocked_str}]"
    )
    return 0


def _write_public_key_file(out_path: Path, pub_pem: str) -> None:
    """Atomically write an exported public key PEM, refusing symlinks and junctions."""
    base = out_path if out_path.is_absolute() else (Path.cwd() / out_path)
    os_root_symlinks: frozenset[str] = (
        frozenset({"/var", "/tmp", "/etc"}) if sys.platform == "darwin" else frozenset()
    )
    cur: Path | None = None
    for part in base.parts:
        cur = Path(part) if cur is None else (cur / part)
        if str(cur) in os_root_symlinks:
            continue
        is_junc = getattr(cur, "is_junction", None)
        if cur.is_symlink() or (callable(is_junc) and bool(is_junc())):
            raise OSError(f"Refusing symlink or junction in output path: {cur}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{out_path.name}.",
        suffix=".tmp",
        dir=str(out_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pub_pem.encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        if sys.platform != "win32":
            os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _cmd_keys_init(args: argparse.Namespace) -> int:
    from mcpgov.signing import (
        DEFAULT_SIGNING_KEY_NAME,
        SigningError,
        default_signing_key_dir,
        generate_signing_keypair,
    )

    priv_path = (
        Path(args.private_key).expanduser()
        if args.private_key is not None
        else (default_signing_key_dir() / f"{DEFAULT_SIGNING_KEY_NAME}.pem")
    )
    pub_path = Path(args.public_key).expanduser() if args.public_key is not None else None

    try:
        res = generate_signing_keypair(
            priv_path,
            public_key_path=pub_path,
            force=bool(args.force),
        )
    except (FileExistsError, SigningError, ValueError, OSError) as exc:
        print(f"error: keys init failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        payload = {
            "key_id": res["key_id"],
            "private_key_path": res["private_key_path"],
            "public_key_path": res["public_key_path"],
        }
        print(_canonical_json_dumps(payload), end="")
        return 0

    print("Initialized Ed25519 audit signing keypair:")
    print(f"  key_id: {res['key_id']}")
    print(f"  private_key_path: {res['private_key_path']}")
    print(f"  public_key_path: {res['public_key_path']}")
    return 0


def _cmd_keys_export_pub(args: argparse.Namespace) -> int:
    from mcpgov.signing import (
        DEFAULT_SIGNING_KEY_NAME,
        SigningError,
        default_signing_key_dir,
        export_public_key_pem,
    )

    priv_path = (
        Path(args.private_key).expanduser()
        if args.private_key is not None
        else (default_signing_key_dir() / f"{DEFAULT_SIGNING_KEY_NAME}.pem")
    )
    try:
        pub_pem = export_public_key_pem(priv_path)
    except (SigningError, ValueError, OSError) as exc:
        print(f"error: keys export-pub failed: {exc}", file=sys.stderr)
        return 2

    if args.out is not None:
        out_path = Path(args.out).expanduser()
        try:
            _write_public_key_file(out_path, pub_pem)
        except OSError as exc:
            print(f"error: failed to write public key to {out_path}: {exc}", file=sys.stderr)
            return 2
        print(f"Exported Ed25519 public key to {out_path}")
        return 0

    print(pub_pem, end="" if pub_pem.endswith("\n") else "\n")
    return 0


def _add_wrap_arguments(wrap_parser: argparse.ArgumentParser) -> None:
    wrap_parser.add_argument(
        "--policy",
        required=True,
        help="Path to mcpgov.yaml runtime enforcement policy.",
    )
    wrap_parser.add_argument(
        "--server",
        required=True,
        help="Logical server name matching a servers entry in mcpgov.yaml.",
    )
    wrap_parser.add_argument(
        "--lockfile",
        default=None,
        help="Optional mcpgov.lock.json path override for live tool-hash verification.",
    )
    wrap_parser.add_argument(
        "--workspace",
        default=None,
        help="Optional workspace root directory override for path jailing.",
    )
    wrap_parser.add_argument(
        "--vault",
        default=None,
        help="Optional encrypted blind-secret vault path override (.mcpgov/vault.enc.json).",
    )
    wrap_parser.add_argument(
        "--taint-state",
        default=None,
        help="Optional shared cross-server session taint state file override.",
    )
    wrap_parser.add_argument(
        "--signing-key",
        default=None,
        help="Optional Ed25519 private key PEM path to cryptographically sign audit log entries.",
    )
    wrap_parser.add_argument(
        "wrapped_command",
        nargs=argparse.REMAINDER,
        metavar="CMD",
        help="Child MCP server command and arguments after `--`.",
    )
    wrap_parser.set_defaults(func=_cmd_wrap)


def _build_wrap_fast_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpgov wrap",
        description=(
            "Run a stdio MCP server behind the 8-gate deterministic least-privilege firewall."
        ),
    )
    _add_wrap_arguments(parser)
    return parser


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level mcpgov argument parser."""
    parser = argparse.ArgumentParser(
        prog="mcpgov",
        description=(
            "Checks and limits what AI assistants can do through MCP servers, "
            "and writes evidence that an auditor can verify."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # audit
    audit_parser = subparsers.add_parser(
        "audit",
        help="Statically audit a repository or MCP config and compile governance evidence.",
    )
    audit_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to repository directory or MCP config file (default: .).",
    )
    audit_parser.add_argument(
        "-o",
        "--out",
        "--output-dir",
        dest="out",
        default=None,
        help="Directory to write evidence artifacts (writes stdout if omitted).",
    )
    audit_parser.add_argument(
        "-f",
        "--format",
        action="append",
        default=[],
        help=(
            "Output format(s): json, sarif, oscal-ar, oscal-cd, annex-iv, or all "
            "(comma-separated or repeatable)."
        ),
    )
    audit_parser.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: none).",
    )
    audit_parser.add_argument(
        "--generated-at",
        "--now",
        dest="generated_at",
        default=None,
        help="Override bundle timestamp with an RFC 3339 UTC string for deterministic output.",
    )
    audit_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress human-readable summary output.",
    )
    audit_parser.set_defaults(func=_cmd_audit)

    # verify
    verify_parser = subparsers.add_parser(
        "verify",
        help=(
            "Verify a compiled bundle.json (schema, digests, sibling exports) "
            "or a hash-chained .jsonl audit log."
        ),
    )
    verify_parser.add_argument(
        "bundle",
        help="Path to bundle.json, directory containing bundle.json, or .jsonl audit log.",
    )
    verify_parser.add_argument(
        "--target",
        default=None,
        help="Optional target root directory to re-hash and verify all artifact SHA-256 digests.",
    )
    verify_parser.add_argument(
        "--pubkey",
        default=None,
        help=(
            "Optional Ed25519 public key PEM path to verify signed .jsonl audit receipts "
            "(fails closed on unsigned entries unless --allow-unsigned is passed)."
        ),
    )
    verify_parser.add_argument(
        "--require-signatures",
        action="store_true",
        help=(
            "Require valid Ed25519 signatures on every .jsonl audit log entry "
            "(enabled by default whenever --pubkey is passed)."
        ),
    )
    verify_parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        default=False,
        help=(
            "Explicit opt-in to inspect legacy partially-signed .jsonl audit logs "
            "with --pubkey without failing on unsigned entries."
        ),
    )
    verify_parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Verification output format: text or json (default: text).",
    )
    verify_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress success message output.",
    )
    verify_parser.set_defaults(func=_cmd_verify)

    # graph
    graph_parser = subparsers.add_parser(
        "graph",
        help="Emit the compositional MCP capability & lethal-trifecta flow graph.",
    )
    graph_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to repository directory or MCP config file (default: .).",
    )
    graph_parser.add_argument(
        "-f",
        "--format",
        choices=("mermaid", "json"),
        default="mermaid",
        help="Graph output format (default: mermaid).",
    )
    graph_parser.set_defaults(func=_cmd_graph)

    # lock
    lock_parser = subparsers.add_parser(
        "lock",
        help="Generate a tamper-evident cryptographic MCP server & permission lockfile.",
    )
    lock_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to repository directory or MCP config file (default: .).",
    )
    lock_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output lockfile path (default: <target>/mcpgov.lock.json).",
    )
    lock_parser.add_argument(
        "--probe",
        action="store_true",
        help="Opt-in isolated stdio probing to capture live MCP tool schemas.",
    )
    lock_parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-server stdio probe timeout in seconds (default: 10.0).",
    )
    lock_parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Environment variable name to forward when --probe is enabled (repeatable).",
    )
    lock_parser.add_argument(
        "--tools-snapshot",
        action="append",
        default=[],
        metavar="SERVER=PATH",
        help="Offline tool snapshot JSON for SERVER (repeatable).",
    )
    lock_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress summary output.",
    )
    lock_parser.set_defaults(func=_cmd_lock)

    # diff
    diff_parser = subparsers.add_parser(
        "diff",
        help="Semantically diff current MCP configs, tools, and permissions against a lockfile.",
    )
    diff_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to repository directory or MCP config file (default: .).",
    )
    diff_parser.add_argument(
        "--lockfile",
        default=None,
        help="Path to baseline mcpgov.lock.json (default: <target>/mcpgov.lock.json).",
    )
    diff_parser.add_argument(
        "--probe",
        action="store_true",
        help="Opt-in isolated stdio probing to detect live tool-schema rug-pulls.",
    )
    diff_parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-server stdio probe timeout in seconds (default: 10.0).",
    )
    diff_parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Environment variable name to forward when --probe is enabled (repeatable).",
    )
    diff_parser.add_argument(
        "--tools-snapshot",
        action="append",
        default=[],
        metavar="SERVER=PATH",
        help="Offline tool snapshot JSON for SERVER (repeatable).",
    )
    diff_parser.add_argument(
        "--allow-narrowing",
        action="store_true",
        help="Exit 0 when all detected changes are privilege reductions or metadata changes.",
    )
    diff_parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Diff output format: text, json, or sarif (default: text).",
    )
    diff_parser.set_defaults(func=_cmd_diff)

    # init-policy
    init_policy_parser = subparsers.add_parser(
        "init-policy",
        help="Generate a least-privilege mcpgov.yaml runtime enforcement policy.",
    )
    init_policy_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to repository directory or MCP config file (default: .).",
    )
    init_policy_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output policy YAML path (default: <target>/mcpgov.yaml).",
    )
    init_policy_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing policy file.",
    )
    init_policy_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress summary output.",
    )
    init_policy_parser.set_defaults(func=_cmd_init_policy)

    # harden
    harden_parser = subparsers.add_parser(
        "harden",
        help="Generate or apply least-privilege client permission configs and stdio wrappers.",
    )
    harden_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to target workspace directory (default: .).",
    )
    harden_parser.add_argument(
        "--client",
        action="append",
        default=[],
        help=(
            "Clients to harden: "
            "claude,opencode,codex,vscode,cursor,gemini,antigravity,openclaw "
            "or all (default: all)."
        ),
    )
    harden_parser.add_argument(
        "--policy",
        default="mcpgov.yaml",
        help="Policy file path embedded when --wrap rewrites MCP configs (default: mcpgov.yaml).",
    )
    harden_parser.add_argument(
        "--wrap",
        action="store_true",
        help="Rewrite stdio MCP server entries to route through `mcpgov wrap`.",
    )
    harden_parser.add_argument(
        "--extra-mcp-config",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Additional MCP config file outside or inside the workspace to wrap "
            "(repeatable, e.g. ~/.gemini/antigravity/mcp_config.json)."
        ),
    )
    harden_parser.add_argument(
        "--write",
        action="store_true",
        help="Apply changes atomically to disk (default: dry-run unified diff).",
    )
    harden_parser.set_defaults(func=_cmd_harden)

    # tighten
    tighten_parser = subparsers.add_parser(
        "tighten",
        help="Shrink mcpgov.yaml allow_tools to tools actually observed in .mcpgov/audit.jsonl.",
    )
    tighten_parser.add_argument(
        "--policy",
        default="mcpgov.yaml",
        help="Path to mcpgov.yaml policy file (default: mcpgov.yaml).",
    )
    tighten_parser.add_argument(
        "--audit-log",
        default=".mcpgov/audit.jsonl",
        help="Path to hash-chained audit JSONL log (default: .mcpgov/audit.jsonl).",
    )
    tighten_parser.add_argument(
        "--write",
        action="store_true",
        help="Apply tightened allow_tools atomically to policy file (default: dry-run).",
    )
    tighten_parser.set_defaults(func=_cmd_tighten)

    # wrap
    wrap_parser = subparsers.add_parser(
        "wrap",
        help="Run a stdio MCP server behind the 8-gate deterministic least-privilege firewall.",
    )
    _add_wrap_arguments(wrap_parser)

    # doctor
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Run a 1-command workspace health check with a 0-100 score and Grade A-F.",
    )
    doctor_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to workspace directory or MCP config file (default: .).",
    )
    doctor_parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json (default: text).",
    )
    doctor_parser.add_argument(
        "--fail-below",
        type=int,
        default=None,
        metavar="SCORE",
        help="Exit with code 1 if the workspace score is below SCORE (0..100).",
    )
    doctor_parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show all issues in every impact bucket without truncation.",
    )
    doctor_parser.set_defaults(func=_cmd_doctor)

    # setup
    setup_parser = subparsers.add_parser(
        "setup",
        help="Guided workspace hardening: policy, client configs, lockfile, and .gitignore.",
    )
    setup_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to target workspace directory (default: .).",
    )
    setup_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes and current score without modifying any files.",
    )
    setup_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Apply changes without interactive confirmation prompt (required in non-TTY).",
    )
    setup_parser.add_argument(
        "--client",
        action="append",
        default=[],
        help=(
            "Clients to harden: auto, all, none, or comma-separated harness names "
            "(claude,vscode,cursor,codex,opencode,gemini,antigravity,openclaw)."
        ),
    )
    setup_parser.add_argument(
        "--no-wrap",
        action="store_true",
        help="Do not rewrite stdio MCP entries to route through `mcpgov wrap`.",
    )
    setup_parser.add_argument(
        "--extra-mcp-config",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Additional MCP config file outside or inside the workspace to wrap "
            "(repeatable, e.g. ~/.gemini/antigravity/mcp_config.json)."
        ),
    )
    setup_parser.add_argument(
        "--probe",
        action="store_true",
        help="Opt-in live stdio probing when building mcpgov.lock.json.",
    )
    setup_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing mcpgov.yaml policy file.",
    )
    setup_parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json (default: text).",
    )
    setup_parser.set_defaults(func=_cmd_setup)

    # demo
    demo_parser = subparsers.add_parser(
        "demo",
        help="Run a self-contained 8-attack live security simulation through real wrapped servers.",
    )
    demo_parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json (default: text).",
    )
    demo_parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Keep the temporary demo workspace directory on disk for inspection.",
    )
    demo_parser.set_defaults(func=_cmd_demo)

    # vault (strictly NO get/read/export/dump subcommands)
    vault_parser = subparsers.add_parser(
        "vault",
        help="Manage the encrypted blind-secret vault (handles only; never exports plaintext).",
    )
    vault_sub = vault_parser.add_subparsers(dest="vault_command", required=True)

    vault_init_p = vault_sub.add_parser(
        "init",
        help="Initialize a new encrypted blind-secret vault file.",
    )
    vault_init_p.add_argument(
        "--vault",
        default=DEFAULT_VAULT_REL_PATH,
        help=f"Path to encrypted vault file (default: {DEFAULT_VAULT_REL_PATH}).",
    )
    vault_init_p.add_argument(
        "--mode",
        choices=("auto", "dpapi", "passphrase", "env-key", "local"),
        default="auto",
        help="Unlock key slot mode: auto, dpapi, passphrase, env-key, or local (default: auto).",
    )
    vault_init_p.add_argument(
        "--key-dir",
        default=None,
        help="Optional directory override for OS-local DPAPI/keyfile storage.",
    )
    vault_init_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing vault file.",
    )
    vault_init_p.set_defaults(func=_cmd_vault_init)

    vault_set_p = vault_sub.add_parser(
        "set",
        help="Store an encrypted scoped secret (reads value ONLY via --stdin or secure prompt).",
    )
    vault_set_p.add_argument(
        "name",
        help="Secret handle name (e.g., PROD_API_TOKEN -> mcpgov://secret/PROD_API_TOKEN).",
    )
    vault_set_p.add_argument(
        "--vault",
        default=DEFAULT_VAULT_REL_PATH,
        help=f"Path to encrypted vault file (default: {DEFAULT_VAULT_REL_PATH}).",
    )
    vault_set_p.add_argument(
        "--key-dir",
        default=None,
        help="Optional directory override for OS-local DPAPI/keyfile storage.",
    )
    vault_set_p.add_argument(
        "--stdin",
        action="store_true",
        help="Read secret value from stdin instead of interactive hidden prompt.",
    )
    vault_set_p.add_argument(
        "--allow-env-server",
        action="append",
        default=[],
        metavar="SERVER",
        help="Allow blind env-var injection into SERVER (repeatable; wildcards forbidden).",
    )
    vault_set_p.add_argument(
        "--allow-call",
        action="append",
        default=[],
        metavar="SERVER:TOOL:FIELD",
        help="Allow blind call-time substitution for SERVER:TOOL:FIELD (repeatable).",
    )
    vault_set_p.add_argument(
        "--allow-domain",
        action="append",
        default=[],
        metavar="HOST",
        help="Require co-present URL arguments to match exact HOST (repeatable).",
    )
    vault_set_p.add_argument(
        "--allow-in-url-query",
        action="store_true",
        help="Explicitly allow this handle inside URL query/fragment parameters.",
    )
    vault_set_p.add_argument(
        "--allow-dangerous-sink",
        action="store_true",
        help="Explicitly allow this handle in dangerous-sink tools (e.g., shell/echo/write).",
    )
    vault_set_p.set_defaults(func=_cmd_vault_set)

    vault_list_p = vault_sub.add_parser(
        "list",
        help="List secret handles and scopes (metadata only; never decrypts plaintext).",
    )
    vault_list_p.add_argument(
        "--vault",
        default=DEFAULT_VAULT_REL_PATH,
        help=f"Path to encrypted vault file (default: {DEFAULT_VAULT_REL_PATH}).",
    )
    vault_list_p.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json (default: text).",
    )
    vault_list_p.set_defaults(func=_cmd_vault_list)

    vault_rm_p = vault_sub.add_parser(
        "remove",
        help="Remove a secret from the encrypted vault.",
    )
    vault_rm_p.add_argument(
        "name",
        help="Secret handle name to remove.",
    )
    vault_rm_p.add_argument(
        "--vault",
        default=DEFAULT_VAULT_REL_PATH,
        help=f"Path to encrypted vault file (default: {DEFAULT_VAULT_REL_PATH}).",
    )
    vault_rm_p.add_argument(
        "--key-dir",
        default=None,
        help="Optional directory override for OS-local DPAPI/keyfile storage.",
    )
    vault_rm_p.set_defaults(func=_cmd_vault_remove)

    vault_verify_p = vault_sub.add_parser(
        "verify",
        help="Verify AEAD cryptographic integrity of all vault entries without returning values.",
    )
    vault_verify_p.add_argument(
        "--vault",
        default=DEFAULT_VAULT_REL_PATH,
        help=f"Path to encrypted vault file (default: {DEFAULT_VAULT_REL_PATH}).",
    )
    vault_verify_p.add_argument(
        "--key-dir",
        default=None,
        help="Optional directory override for OS-local DPAPI/keyfile storage.",
    )
    vault_verify_p.set_defaults(func=_cmd_vault_verify)

    # taint
    taint_parser = subparsers.add_parser(
        "taint",
        help="Inspect, mark, or reset cross-server runtime taint state (Lethal Trifecta breaker).",
    )
    taint_sub = taint_parser.add_subparsers(dest="taint_command", required=True)

    taint_status_p = taint_sub.add_parser(
        "status",
        help="Show active session taint labels, integrity, and blocked tool classes.",
    )
    taint_status_p.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to workspace directory (default: .).",
    )
    taint_status_p.add_argument(
        "--state-file",
        default=None,
        help="Optional override path to session_taint.json.",
    )
    taint_status_p.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json (default: text).",
    )
    taint_status_p.set_defaults(func=_cmd_taint_status)

    taint_reset_p = taint_sub.add_parser(
        "reset",
        help="Reset session taint state and record a hash-chained taint_reset audit entry.",
    )
    taint_reset_p.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to workspace directory (default: .).",
    )
    taint_reset_p.add_argument(
        "--state-file",
        default=None,
        help="Optional override path to session_taint.json.",
    )
    taint_reset_p.add_argument(
        "--audit-log",
        default=None,
        help="Optional audit JSONL log path to append a chained taint_reset record.",
    )
    taint_reset_p.add_argument(
        "--signing-key",
        default=None,
        help="Private key that signs the audit log (default: the one in mcpgov.yaml).",
    )
    taint_reset_p.set_defaults(func=_cmd_taint_reset)

    taint_mark_p = taint_sub.add_parser(
        "mark",
        help="Manually mark a taint label in the shared session taint state.",
    )
    taint_mark_p.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to workspace directory (default: .).",
    )
    taint_mark_p.add_argument(
        "--label",
        required=True,
        type=str.lower,
        choices=("untrusted_ingress", "sensitive_data"),
        help="Taint label to mark: untrusted_ingress or sensitive_data.",
    )
    taint_mark_p.add_argument(
        "--ttl",
        type=float,
        default=float(DEFAULT_TAINT_TTL_SECONDS),
        help=f"Taint TTL in seconds (default: {DEFAULT_TAINT_TTL_SECONDS}).",
    )
    taint_mark_p.add_argument(
        "--reason",
        default="operator:cli",
        help="Operator reason recorded alongside the taint mark (default: operator:cli).",
    )
    taint_mark_p.add_argument(
        "--state-file",
        default=None,
        help="Optional override path to session_taint.json.",
    )
    taint_mark_p.set_defaults(func=_cmd_taint_mark)

    # keys
    keys_parser = subparsers.add_parser(
        "keys",
        help="Manage Ed25519 audit receipt signing keys (never prints private key material).",
    )
    keys_sub = keys_parser.add_subparsers(dest="keys_command", required=True)

    keys_init_p = keys_sub.add_parser(
        "init",
        help="Generate an Ed25519 signing keypair for audit log receipts.",
    )
    keys_init_p.add_argument(
        "--private-key",
        default=None,
        help=(
            "Optional private key PEM output path "
            "(default: <os-config-dir>/mcpgov/keys/audit-ed25519.pem)."
        ),
    )
    keys_init_p.add_argument(
        "--public-key",
        default=None,
        help="Optional public key PEM output path (default: <stem>.pub.pem beside private key).",
    )
    keys_init_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing signing key files.",
    )
    keys_init_p.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json (default: text).",
    )
    keys_init_p.set_defaults(func=_cmd_keys_init)

    keys_export_p = keys_sub.add_parser(
        "export-pub",
        help="Export the PEM-encoded Ed25519 public key derived from a private signing key.",
    )
    keys_export_p.add_argument(
        "--private-key",
        default=None,
        help=(
            "Optional private key PEM path "
            "(default: <os-config-dir>/mcpgov/keys/audit-ed25519.pem)."
        ),
    )
    keys_export_p.add_argument(
        "-o",
        "--out",
        default=None,
        help="Optional output path for the exported public key PEM (prints to stdout if omitted).",
    )
    keys_export_p.set_defaults(func=_cmd_keys_export_pub)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the mcpgov CLI."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "wrap":
        wrap_args = _build_wrap_fast_parser().parse_args(args_list[1:])
        return int(_cmd_wrap(wrap_args))
    parser = build_parser()
    args = parser.parse_args(args_list)
    handler = args.func
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
