"""Command-line interface for mcpgov."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from collections.abc import Sequence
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
from mcpgov.ingest import collect_bundle_inputs
from mcpgov.models import AssessmentStatus, AuditBundle, Severity

_ALL_FORMATS: tuple[str, ...] = ("json", "sarif", "oscal-ar", "oscal-cd", "annex-iv")

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_FAIL_ON_CHOICES: tuple[str, ...] = ("none", "info", "low", "medium", "high", "critical")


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

    artifacts, servers = collect_bundle_inputs(target)
    target_label = target.as_posix()
    bundle = analyze_bundle(target_label, artifacts, servers, generated_at=generated_at)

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


def _verify_sibling_exports(bundle: AuditBundle, bundle_file: Path) -> list[str]:
    errors: list[str] = []
    bundle_digests = {a.sha256 for a in bundle.artifacts}
    parent = bundle_file.parent

    sarif_path = parent / "results.sarif.json"
    if sarif_path.is_file():
        try:
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid SARIF file {sarif_path}: {exc}")
        else:
            if sarif.get("version") != "2.1.0" or not isinstance(sarif.get("runs"), list):
                errors.append(f"SARIF file {sarif_path} missing valid version 2.1.0 or runs[]")
            else:
                for run in sarif["runs"]:
                    for result in run.get("results", []):
                        props = result.get("properties", {})
                        for digest in props.get("evidence_digests", []):
                            if digest not in bundle_digests:
                                errors.append(
                                    f"SARIF result references unknown digest not in bundle: "
                                    f"{digest}"
                                )

    oscal_ar_path = parent / "oscal-assessment-results.json"
    if oscal_ar_path.is_file():
        try:
            oscal_ar = json.loads(oscal_ar_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid OSCAL AR file {oscal_ar_path}: {exc}")
        else:
            ar_root = oscal_ar.get("assessment-results")
            if not isinstance(ar_root, dict):
                errors.append(f"OSCAL AR file {oscal_ar_path} missing assessment-results root")
            else:
                meta = ar_root.get("metadata", {})
                if meta.get("oscal-version") != "1.1.2":
                    errors.append(f"OSCAL AR file {oscal_ar_path} has non-1.1.2 oscal-version")

    return errors


def _cmd_verify(args: argparse.Namespace) -> int:
    bundle_path = Path(args.bundle)
    if bundle_path.is_dir():
        bundle_path = bundle_path / "bundle.json"

    if not bundle_path.is_file():
        print(f"error: bundle file not found: {bundle_path}", file=sys.stderr)
        return 2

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
        base_root = target_root.parent if target_root.is_file() else target_root
        for artifact in bundle.artifacts:
            candidate = base_root / artifact.path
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

    artifacts, servers = collect_bundle_inputs(target)
    bundle = analyze_bundle(target.as_posix(), artifacts, servers)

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


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level mcpgov argument parser."""
    parser = argparse.ArgumentParser(
        prog="mcpgov",
        description=(
            "Zero-execution, offline MCP & Agent Governance Evidence Compiler "
            "emitting OSCAL 1.1.2, SARIF 2.1.0, and EU AI Act Annex IV artifacts."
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
        help="Verify a compiled bundle.json schema, referential integrity, and on-disk digests.",
    )
    verify_parser.add_argument(
        "bundle",
        help="Path to bundle.json or directory containing bundle.json.",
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

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the mcpgov CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = args.func
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
