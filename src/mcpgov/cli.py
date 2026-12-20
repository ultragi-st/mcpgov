"""Command-line interface for mcpgov."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from mcpgov import __version__
from mcpgov.analyze import analyze_bundle
from mcpgov.export import (
    to_annex_iv_markdown,
    to_json,
    to_oscal_assessment_results,
    to_oscal_component_definition,
    to_sarif,
)
from mcpgov.ingest import collect_extended_inputs
from mcpgov.jsonc import loads_jsonc
from mcpgov.lock import (
    LockfileError,
    ProbeError,
    build_lockfile,
    diff_lockfiles,
    format_diff_json,
    format_diff_sarif,
    format_diff_text,
    load_lockfile,
    load_tools_snapshot,
    verify_lockfile_integrity,
    write_lockfile,
)
from mcpgov.models import (
    ArtifactKind,
    AssessmentStatus,
    AuditBundle,
    McpServerSpec,
    Severity,
    TransportKind,
)
from mcpgov.policy import (
    harden_workspace,
    init_policy,
    tighten_policy,
    verify_audit_jsonl,
)
from mcpgov.wrap import run_wrap

_ALL_FORMATS: tuple[str, ...] = ("json", "sarif", "oscal-ar", "oscal-cd", "annex-iv")
_ALL_HARDEN_CLIENTS: tuple[str, ...] = ("claude", "opencode", "codex", "vscode")

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_FAIL_ON_CHOICES: tuple[str, ...] = ("none", "info", "low", "medium", "high", "critical")

_VERIFIED_SOURCE_KINDS: frozenset[ArtifactKind] = frozenset(
    {
        ArtifactKind.SOURCE_PYTHON,
        ArtifactKind.SOURCE_TS,
        ArtifactKind.SOURCE_JS,
    }
)

_VERIFIED_REQUIRED_KINDS: frozenset[ArtifactKind] = frozenset(
    {
        ArtifactKind.MCP_CONFIG,
        ArtifactKind.CLIENT_CONFIG,
        ArtifactKind.TOOL_MANIFEST,
        ArtifactKind.INSTRUCTION,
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
        return _ALL_HARDEN_CLIENTS
    selected: list[str] = []
    for item in raw_items:
        for token in item.split(","):
            name = token.strip().lower()
            if not name:
                continue
            if name == "all":
                for client in _ALL_HARDEN_CLIENTS:
                    if client not in selected:
                        selected.append(client)
            elif name not in selected:
                selected.append(name)
    return tuple(selected) if selected else _ALL_HARDEN_CLIENTS


def _canonical_json_dumps(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _write_outputs(bundle: AuditBundle, out_dir: Path, formats: Sequence[str]) -> dict[str, Path]:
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
            f"  Controls: satisfied={status_counts[AssessmentStatus.SATISFIED]} "
            f"not_satisfied={status_counts[AssessmentStatus.NOT_SATISFIED]} "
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
    threshold = _SEVERITY_ORDER[Severity(fail_on)]
    return any(_SEVERITY_ORDER[f.severity] >= threshold for f in bundle.findings)


def _cmd_audit(args: argparse.Namespace) -> int:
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
    bundle_path = Path(args.bundle)
    if bundle_path.is_dir():
        bundle_path = bundle_path / "bundle.json"

    if not bundle_path.is_file():
        print(f"error: file not found: {bundle_path}", file=sys.stderr)
        return 2

    if bundle_path.suffix.lower() == ".jsonl":
        ok, audit_errors = verify_audit_jsonl(bundle_path)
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
            print(f"OK: {bundle_path} verified: valid SHA-256 hash chain")
        return 0

    try:
        raw_text = bundle_path.read_text(encoding="utf-8")
        bundle = AuditBundle.model_validate_json(raw_text)
    except (OSError, ValidationError, ValueError) as exc:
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
            if disk_art.kind not in _VERIFIED_REQUIRED_KINDS:
                continue
            disk_rel = disk_art.path.replace("\\", "/")
            if disk_art.kind in _VERIFIED_SOURCE_KINDS and disk_rel not in mcp_source_paths:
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
            if recomp_a.status is AssessmentStatus.NOT_SATISFIED:
                if rec_status is None:
                    errors.append(
                        f"Recomputed NOT_SATISFIED control assessment missing from bundle: {cid}"
                    )
                elif rec_status is not AssessmentStatus.NOT_SATISFIED:
                    errors.append(
                        f"Forged control assessment for {cid}: "
                        f"recomputed not_satisfied, bundle claims {rec_status.value}"
                    )
            elif (
                recomp_a.status is not AssessmentStatus.SATISFIED
                and rec_status is AssessmentStatus.SATISFIED
            ):
                errors.append(
                    f"Forged control assessment for {cid}: "
                    f"recomputed {recomp_a.status.value}, bundle claims satisfied"
                )

    errors.extend(_verify_sibling_exports(bundle, bundle_path))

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
        elif rel_lower.endswith(".zed/settings.json"):
            keys = ("context_servers", "mcpServers")
        elif rel_lower.endswith(".vscode/mcp.json"):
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
        if srv.transport is not TransportKind.STDIO or not srv.command:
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
    target = Path(args.target)
    if not target.exists():
        print(f"error: target path does not exist: {target}", file=sys.stderr)
        return 2

    clients = _parse_harden_clients(args.client)
    try:
        changes = harden_workspace(
            target,
            clients=clients,
            policy_path=args.policy,
            wrap_stdio=args.wrap,
            write=args.write,
        )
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

    try:
        return run_wrap(
            policy_path=policy_path,
            server_name=args.server,
            command=cmd,
            lockfile_path=lockfile_path,
            workspace_root=workspace_root,
        )
    except (ValueError, FileNotFoundError, OSError) as exc:
        print(f"error: wrap failed: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level mcpgov argument parser."""
    parser = argparse.ArgumentParser(
        prog="mcpgov",
        description=(
            "Offline MCP & AI agent least-privilege governance engine: static audit, "
            "cryptographic schema lockfiles, stdio runtime firewall, and hardening compiler."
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
        help="Clients to harden: claude,opencode,codex,vscode or all (default: all).",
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
        "wrapped_command",
        nargs=argparse.REMAINDER,
        metavar="CMD",
        help="Child MCP server command and arguments after `--`.",
    )
    wrap_parser.set_defaults(func=_cmd_wrap)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the mcpgov CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = args.func
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
