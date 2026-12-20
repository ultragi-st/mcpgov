"""1-command workspace health checker and game-proof 0-100 security scoring engine."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from pydantic import ValidationError

from mcpgov.analyze import analyze_bundle
from mcpgov.ingest import collect_extended_inputs
from mcpgov.lock import (
    DiffCategory,
    LockfileError,
    build_lockfile,
    diff_lockfiles,
    load_lockfile,
    verify_lockfile_integrity,
)
from mcpgov.models import Finding, McpServerSpec, Severity, TransportKind
from mcpgov.policy import (
    PolicyConfig,
    parse_mcpgov_wrap_invocation,
    verify_audit_jsonl_detailed,
)
from mcpgov.taint import get_taint_status
from mcpgov.wrap import load_policy_dict

BUCKET_EXFILTRATION = "Data Exfiltration & Lethal Trifecta"
BUCKET_SECRETS = "Exposed Secrets & API Keys"
BUCKET_EXECUTION = "Unsafe Auto-Execution & Sandbox Escapes"
BUCKET_RUG_PULL = "Tool Rug-Pulls & Hidden Prompt Injection"
BUCKET_HYGIENE = "Transport & Config Hygiene"

IMPACT_BUCKETS: tuple[str, ...] = (
    BUCKET_EXFILTRATION,
    BUCKET_SECRETS,
    BUCKET_EXECUTION,
    BUCKET_RUG_PULL,
    BUCKET_HYGIENE,
)

_RULE_BUCKET_MAP: dict[str, str] = {
    # Bucket 1: Data Exfiltration & Lethal Trifecta
    "MCP-FLOW-001": BUCKET_EXFILTRATION,
    "MCP-FLOW-002": BUCKET_EXFILTRATION,
    "MCP-CFG-004": BUCKET_EXFILTRATION,
    "MCP-AST-003": BUCKET_EXFILTRATION,
    # Bucket 2: Exposed Secrets & API Keys
    "MCP-CFG-003": BUCKET_SECRETS,
    "MCP-SKILL-002": BUCKET_SECRETS,
    # Bucket 3: Unsafe Auto-Execution & Sandbox Escapes
    "MCP-AGENT-001": BUCKET_EXECUTION,
    "MCP-AGENT-002": BUCKET_EXECUTION,
    "MCP-AGENT-003": BUCKET_EXECUTION,
    "MCP-AGENT-005": BUCKET_EXECUTION,
    "MCP-PERM-001": BUCKET_EXECUTION,
    "MCP-PERM-002": BUCKET_EXECUTION,
    "MCP-CFG-001": BUCKET_EXECUTION,
    "MCP-CFG-005": BUCKET_EXECUTION,
    "MCP-CFG-007": BUCKET_EXECUTION,
    "MCP-AST-001": BUCKET_EXECUTION,
    "MCP-AST-002": BUCKET_EXECUTION,
    "MCP-SKILL-004": BUCKET_EXECUTION,
    "MCP-SKILL-005": BUCKET_EXECUTION,
    # Bucket 4: Tool Rug-Pulls & Hidden Prompt Injection
    "MCP-INJ-001": BUCKET_RUG_PULL,
    "MCP-SCHEMA-001": BUCKET_RUG_PULL,
    "MCP-SC-001": BUCKET_RUG_PULL,
    "MCP-SC-002": BUCKET_RUG_PULL,
    "MCP-SKILL-001": BUCKET_RUG_PULL,
    "MCP-SKILL-003": BUCKET_RUG_PULL,
    # Bucket 5: Transport & Config Hygiene
    "MCP-CFG-002": BUCKET_HYGIENE,
    "MCP-CFG-006": BUCKET_HYGIENE,
}

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_PER_RULE_DEDUCTION: dict[Severity, tuple[int, int, int]] = {
    # severity -> (first_hit, repeat_hit, cap_per_rule)
    Severity.CRITICAL: (18, 6, 36),
    Severity.HIGH: (10, 4, 22),
    Severity.MEDIUM: (4, 2, 10),
}

_LOW_TOTAL_CAP = 5
_LOCK_MISSING_OR_DRIFT_PENALTY = 8
_LOCK_TAMPERED_PENALTY = 15
_POLICY_OR_WRAP_PENALTY = 7
_INTEGRITY_TAMPERED_PENALTY = 15
_POLICY_GAMING_HIGH_PENALTY = 12
_POLICY_GAMING_REVERSE_RPC_PENALTY = 11
_POLICY_GAMING_MED_PENALTY = 8
_FAIL_SAFE_CAP = 69


@dataclass(frozen=True)
class DoctorIssue:
    """Plain-language security or hygiene issue attributed to an impact bucket."""

    bucket: str
    severity: str
    summary: str
    location: str
    rule_id: str

    def to_dict(self) -> dict[str, str]:
        """Serialize this issue into a JSON-compatible dictionary."""
        return {
            "bucket": self.bucket,
            "severity": self.severity,
            "summary": self.summary,
            "location": self.location,
            "rule_id": self.rule_id,
        }


@dataclass(frozen=True)
class DoctorReport:
    """Complete workspace health summary, game-proof 0-100 score, and next steps."""

    target: str
    score: int | None
    grade: str
    has_ai_surface: bool
    clients_detected: tuple[str, ...]
    servers_detected: tuple[str, ...]
    lockfile_status: str
    policy_status: str
    wrapped_servers: int
    total_stdio_servers: int
    vault_secrets: int
    audit_log_status: str
    taint_status: str
    issues_by_bucket: dict[str, list[DoctorIssue]]
    recommendations: tuple[str, ...]
    skills_detected: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the doctor report into a JSON-compatible dictionary."""
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "has_ai_surface": self.has_ai_surface,
            "clients_detected": list(self.clients_detected),
            "servers_detected": list(self.servers_detected),
            "skills_detected": list(self.skills_detected),
            "lockfile_status": self.lockfile_status,
            "policy_status": self.policy_status,
            "wrapped_servers": self.wrapped_servers,
            "total_stdio_servers": self.total_stdio_servers,
            "vault_secrets": self.vault_secrets,
            "audit_log_status": self.audit_log_status,
            "taint_status": self.taint_status,
            "issues_by_bucket": {
                bucket: [issue.to_dict() for issue in issues]
                for bucket, issues in self.issues_by_bucket.items()
            },
            "recommendations": list(self.recommendations),
        }


def _resolve_contained_path(base_dir: Path, raw_rel: Any, default_rel: str) -> tuple[Path, str]:
    """Resolve a workspace-relative path, falling back if it escapes ``base_dir``."""
    resolved_base = base_dir.resolve()
    rel = raw_rel.strip() if isinstance(raw_rel, str) and raw_rel.strip() else default_rel
    try:
        candidate = (resolved_base / rel).resolve()
        if candidate.is_relative_to(resolved_base):
            return candidate, candidate.relative_to(resolved_base).as_posix()
    except OSError:
        pass
    fallback = (resolved_base / default_rel).resolve()
    return fallback, default_rel


def _is_disabled_server(server: McpServerSpec) -> bool:
    return server.metadata.get("disabled", "").strip().lower() == "true"


def _is_wrapped_server(server: McpServerSpec) -> bool:
    if not server.command:
        return False
    return parse_mcpgov_wrap_invocation(server.command, server.args) is not None


def _bucket_for_finding(finding: Finding) -> str:
    if finding.rule_id == "MCP-AGENT-004":
        if (
            "missing_secret_denies" in finding.metadata
            or "secret-path" in finding.title.lower()
            or "secret path" in finding.description.lower()
        ):
            return BUCKET_SECRETS
        return BUCKET_EXECUTION
    return _RULE_BUCKET_MAP.get(finding.rule_id, BUCKET_HYGIENE)


def _format_location(finding: Finding) -> str:
    if finding.line is not None:
        return f"{finding.artifact_path}:{finding.line}"
    return finding.artifact_path


def _inspect_policy(
    policy_path: Path,
) -> tuple[str, dict[str, Any] | None, PolicyConfig | None, str | None]:
    """Return ``(status, raw_policy_dict, validated_model, error_or_none)``."""
    if not policy_path.is_file():
        return "missing", None, None, None
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        raw_loaded = yaml.safe_load(raw_text)
        if raw_loaded is None:
            raw_loaded = {}
        if not isinstance(raw_loaded, dict):
            return "invalid", None, None, f"Policy file {policy_path.name} must be a YAML mapping"
        loaded = load_policy_dict(policy_path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return "invalid", None, None, str(exc)
    try:
        validated = PolicyConfig.model_validate(raw_loaded)
    except ValidationError as exc:
        first_err = exc.errors()[0] if exc.errors() else None
        if first_err is not None:
            loc = ".".join(str(part) for part in first_err.get("loc", ()))
            msg = str(first_err.get("msg", str(exc)))
            detail = f"{loc}: {msg}" if loc else msg
        else:
            detail = str(exc)
        return "invalid", loaded, None, detail
    return "ok", loaded, validated, None


def _inspect_lockfile(
    lock_path: Path,
    servers: Sequence[McpServerSpec],
    client_profiles: Sequence[Any],
) -> tuple[str, str | None, str]:
    """Return ``(status, detail_message, drift_severity)``."""
    if not lock_path.is_file():
        return "missing", None, "medium"
    try:
        locked = load_lockfile(lock_path)
    except LockfileError as exc:
        return "corrupt", str(exc), "critical"

    integrity_ok, integrity_err = verify_lockfile_integrity(locked)
    if not integrity_ok:
        return "tampered", integrity_err or "lockfile_sha256 verification failed", "critical"

    try:
        current = build_lockfile(servers, client_profiles, existing_lock=locked)
        report = diff_lockfiles(locked, current, allow_narrowing=False)
    except LockfileError as exc:
        return "corrupt", str(exc), "critical"

    if not report.items:
        return "ok", None, "info"

    has_blocking = any(
        item.category in (DiffCategory.RUG_PULL_SUSPECT, DiffCategory.PRIVILEGE_ESCALATION)
        for item in report.items
    )
    drift_sev = "high" if has_blocking else "medium"
    return "drifted", f"{len(report.items)} change(s) vs pinned baseline", drift_sev


def _inspect_vault(vault_path: Path) -> tuple[int, str | None]:
    """Return ``(secret_count, error_if_corrupt)`` by reading public metadata only."""
    if not vault_path.is_file():
        return 0, None
    try:
        raw = json.loads(vault_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return 0, f"Unreadable or invalid JSON in {vault_path.name}: {exc}"
    if not isinstance(raw, dict):
        return 0, f"Vault file {vault_path.name} must contain a JSON object"
    for key in ("secrets", "entries", "items"):
        val = raw.get(key)
        if isinstance(val, (dict, list)):
            return len(val), None
    for key in ("secret_names", "names", "keys"):
        val = raw.get(key)
        if isinstance(val, list):
            return len(val), None
    return 0, None


def _resolve_signing_pubkey_candidate(
    signing_cfg: Mapping[str, Any],
    base_dir: Path | None,
) -> tuple[Path, Path | None]:
    """Return ``(expected_pub_path, private_key_fallback_path)`` for signing verification."""
    from mcpgov.signing import DEFAULT_SIGNING_KEY_NAME, default_signing_key_dir

    raw_key_path = signing_cfg.get("key_path")
    if isinstance(raw_key_path, str) and raw_key_path.strip():
        kp = Path(raw_key_path.strip()).expanduser()
        if not kp.is_absolute() and base_dir is not None:
            kp = base_dir / kp
        if kp.name.lower().endswith(".pub.pem"):
            return kp, None
        pub_candidate = (
            kp.with_suffix(".pub.pem") if kp.suffix.lower() == ".pem" else Path(f"{kp}.pub.pem")
        )
        return pub_candidate, kp

    key_dir = default_signing_key_dir()
    return (
        key_dir / f"{DEFAULT_SIGNING_KEY_NAME}.pub.pem",
        key_dir / f"{DEFAULT_SIGNING_KEY_NAME}.pem",
    )


def _inspect_audit_log(
    audit_path: Path,
    *,
    base_dir: Path | None = None,
    policy_dict: Mapping[str, Any] | None = None,
) -> tuple[str, str | None]:
    """Return ``(status, error_if_tampered)``."""
    if not audit_path.is_file():
        return "none", None

    signing_cfg = policy_dict.get("signing") if isinstance(policy_dict, Mapping) else None
    signing_required = isinstance(signing_cfg, Mapping) and (
        bool(signing_cfg.get("enabled")) or bool(signing_cfg.get("require_signatures"))
    )

    try:
        if not signing_required:
            detail = verify_audit_jsonl_detailed(audit_path)
        else:
            assert isinstance(signing_cfg, Mapping)
            pub_candidate, priv_fallback = _resolve_signing_pubkey_candidate(signing_cfg, base_dir)
            if pub_candidate.exists() or pub_candidate.is_symlink() or priv_fallback is None:
                detail = verify_audit_jsonl_detailed(
                    audit_path,
                    pubkey_path=pub_candidate,
                    require_signatures=True,
                )
            elif priv_fallback.exists() or priv_fallback.is_symlink():
                from mcpgov.signing import SigningError, export_public_key_pem

                try:
                    pub_pem = export_public_key_pem(priv_fallback)
                except (SigningError, OSError, ValueError) as exc:
                    return (
                        "tampered",
                        f"Failed to derive Ed25519 public key from {priv_fallback}: {exc}",
                    )
                with tempfile.TemporaryDirectory(prefix="mcpgov-pub-") as tmp_dir:
                    derived_pub = Path(tmp_dir) / "derived.pub.pem"
                    derived_pub.write_text(pub_pem, encoding="ascii")
                    detail = verify_audit_jsonl_detailed(
                        audit_path,
                        pubkey_path=derived_pub,
                        require_signatures=True,
                    )
            else:
                detail = verify_audit_jsonl_detailed(
                    audit_path,
                    pubkey_path=pub_candidate,
                    require_signatures=True,
                )
    except (OSError, UnicodeDecodeError) as exc:
        return "tampered", str(exc)

    if detail["valid"]:
        return "ok", None
    errors = detail.get("errors") or []
    return "tampered", str(errors[0]) if errors else "audit hash-chain verification failed"


def _inspect_session_taint(taint_path: Path) -> tuple[str, str | None]:
    """Delegate session taint inspection directly to ``mcpgov.taint.get_taint_status``."""
    try:
        status = get_taint_status(taint_path)
    except (OSError, TimeoutError, ValueError) as exc:
        return "corrupt", str(exc)

    if status.get("integrity") == "corrupt":
        reason = status.get("corrupt_reason")
        return "corrupt", str(reason) if reason else "corrupt session taint state"
    if status.get("active_labels"):
        return "tainted", None
    return "clean", None


def _compute_findings_deduction(findings: Sequence[Finding]) -> int:
    """Apply per-rule diminishing deductions across static findings."""
    counts_by_rule_sev: dict[tuple[str, Severity], int] = {}
    low_count = 0

    for finding in findings:
        if finding.severity is Severity.INFO:
            continue
        if finding.severity is Severity.LOW:
            low_count += 1
            continue
        key = (finding.rule_id, finding.severity)
        counts_by_rule_sev[key] = counts_by_rule_sev.get(key, 0) + 1

    total = min(low_count, _LOW_TOTAL_CAP)
    for (_rule_id, severity), count in counts_by_rule_sev.items():
        first, repeat, cap = _PER_RULE_DEDUCTION[severity]
        deduction = first + max(0, count - 1) * repeat
        total += min(deduction, cap)
    return total


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def _build_recommendations(
    *,
    has_ai_surface: bool,
    score: int | None,
    lockfile_status: str,
    policy_status: str,
    wrapped_servers: int,
    total_stdio_servers: int,
    audit_log_status: str,
    taint_status: str,
    issues_by_bucket: Mapping[str, Sequence[DoctorIssue]],
) -> tuple[str, ...]:
    if not has_ai_surface:
        return ("Run 'mcpgov demo' to see 8 live attacks blocked in <1s",)

    recs: list[str] = []

    def _add(cmd: str) -> None:
        if cmd not in recs and len(recs) < 3:
            recs.append(cmd)

    if lockfile_status in {"tampered", "corrupt"}:
        _add(
            "Inspect tampering with 'mcpgov diff .' and rebuild a trusted baseline with "
            "'mcpgov lock . --probe'"
        )
    if audit_log_status == "tampered":
        _add("Investigate log tampering with 'mcpgov verify .mcpgov/audit.jsonl'")
    if taint_status == "corrupt":
        _add("Inspect and reset corrupt '.mcpgov/session_taint.json' before running tools")

    # `setup` is only recommended for gaps it can actually close. Once every stdio server is
    # wrapped and both policy and lockfile exist, re-running it changes nothing, so the
    # remaining execution findings are named explicitly instead (no setup loop).
    setup_complete = (
        policy_status == "ok"
        and lockfile_status != "missing"
        and wrapped_servers >= total_stdio_servers
    )
    needs_setup = (
        lockfile_status == "missing"
        or (
            total_stdio_servers > 0
            and (policy_status != "ok" or wrapped_servers < total_stdio_servers)
        )
        or policy_status == "invalid"
        or (bool(issues_by_bucket[BUCKET_EXECUTION]) and not setup_complete)
    )
    if needs_setup:
        _add(
            "Run 'mcpgov setup' to harden client configs, wrap stdio servers, and pin "
            "mcpgov.lock.json"
        )
    elif issues_by_bucket[BUCKET_EXECUTION]:
        rule_ids = list(
            dict.fromkeys(issue.rule_id for issue in issues_by_bucket[BUCKET_EXECUTION])
        )
        shown = ", ".join(rule_ids[:4]) + (
            f" (+{len(rule_ids) - 4} more)" if len(rule_ids) > 4 else ""
        )
        _add(
            f"Setup is complete; remaining sandbox/approval findings ({shown}) need manual "
            "changes - see 'mcpgov audit .' for each rule's remediation"
        )

    if issues_by_bucket[BUCKET_SECRETS]:
        _add("Move exposed secrets into the encrypted blind vault with 'mcpgov vault set <NAME>'")

    if lockfile_status == "drifted":
        _add("Review drift with 'mcpgov diff .' and refresh the baseline with 'mcpgov lock .'")

    if issues_by_bucket[BUCKET_EXFILTRATION]:
        _add(
            "Restrict egress allowlists in mcpgov.yaml or inspect paths with "
            "'mcpgov audit . --format sarif'"
        )

    if issues_by_bucket[BUCKET_RUG_PULL] and lockfile_status == "ok":
        _add("Review unpinned servers or hidden prompt injections with 'mcpgov audit .'")

    if not recs:
        if audit_log_status == "ok":
            _add(
                "Workspace looks healthy! Run 'mcpgov tighten --policy mcpgov.yaml "
                "--audit-log .mcpgov/audit.jsonl' to shrink allowlists further"
            )
        elif score is not None and score >= 90:
            _add("Workspace looks healthy! Run 'mcpgov diff .' in CI to catch future drift")
        else:
            _add("Run 'mcpgov audit .' for full finding details and remediation guidance")

    return tuple(recs[:3])


def run_doctor(target: Path) -> DoctorReport:
    """Run a 1-command static + runtime posture health check on ``target``."""
    target_path = Path(target)
    ingest = collect_extended_inputs(target_path)
    base_dir = target_path.parent if target_path.is_file() else target_path

    bundle = analyze_bundle(
        target_path=str(base_dir),
        artifacts=ingest.artifacts,
        servers=ingest.servers,
        client_profiles=ingest.client_profiles,
        instruction_hints=ingest.instruction_hints,
        tool_annotations=ingest.tool_annotations,
        parse_errors=ingest.parse_errors,
        skills=ingest.skills,
        target_root=base_dir,
    )

    clients_detected = tuple(sorted({p.client.value for p in ingest.client_profiles}))
    servers_detected = tuple(sorted({s.name for s in ingest.servers}))
    skills_detected = tuple(sorted({s.name for s in ingest.skills}))

    active_stdio = [
        s
        for s in ingest.servers
        if not _is_disabled_server(s) and s.transport is TransportKind.STDIO and bool(s.command)
    ]
    total_stdio_servers = len(active_stdio)

    resolved_base = base_dir.resolve()
    root_policy_path = (resolved_base / "mcpgov.yaml").resolve()
    policy_cache: dict[
        Path, tuple[str, dict[str, Any] | None, PolicyConfig | None, str | None]
    ] = {}

    def _inspect_policy_cached(
        path: Path,
    ) -> tuple[str, dict[str, Any] | None, PolicyConfig | None, str | None]:
        if path not in policy_cache:
            policy_cache[path] = _inspect_policy(path)
        return policy_cache[path]

    policy_status, policy_dict, policy_model, policy_err = _inspect_policy_cached(root_policy_path)

    valid_policies_by_path: dict[Path, tuple[str, PolicyConfig]] = {}
    if policy_status == "ok" and policy_model is not None:
        valid_policies_by_path[root_policy_path] = ("mcpgov.yaml", policy_model)

    invalid_ref_policies: dict[str, tuple[str, str, bool]] = {}
    unwrapped_stdio: list[McpServerSpec] = []
    wrapped_servers = 0

    for srv in active_stdio:
        parsed_wrap = parse_mcpgov_wrap_invocation(srv.command or "", srv.args)
        if parsed_wrap is None:
            unwrapped_stdio.append(srv)
            continue
        raw_pol = (parsed_wrap.policy_path or "").strip()
        if not raw_pol:
            unwrapped_stdio.append(srv)
            invalid_ref_policies.setdefault(
                f"missing-flag:{srv.loc}",
                (
                    srv.loc,
                    f"Wrapped server '{srv.name}' omits required --policy argument",
                    False,
                ),
            )
            continue
        try:
            pol_path_obj = Path(raw_pol).expanduser()
            candidate = (
                pol_path_obj if pol_path_obj.is_absolute() else (resolved_base / pol_path_obj)
            ).resolve()
        except (OSError, ValueError) as exc:
            unwrapped_stdio.append(srv)
            invalid_ref_policies.setdefault(
                f"bad-path:{raw_pol}",
                (
                    raw_pol,
                    f"Wrapped server '{srv.name}' references unreadable policy {raw_pol!r}: {exc}",
                    False,
                ),
            )
            continue

        if not candidate.is_relative_to(resolved_base):
            unwrapped_stdio.append(srv)
            invalid_ref_policies.setdefault(
                f"escape:{candidate.as_posix()}",
                (
                    raw_pol,
                    f"Wrapped server '{srv.name}' references policy outside workspace: {raw_pol!r}",
                    False,
                ),
            )
            continue

        ref_rel = candidate.relative_to(resolved_base).as_posix()
        ref_status, _ref_dict, ref_model, ref_err = _inspect_policy_cached(candidate)
        if ref_status == "ok" and ref_model is not None:
            wrapped_servers += 1
            valid_policies_by_path.setdefault(candidate, (ref_rel, ref_model))
        else:
            unwrapped_stdio.append(srv)
            is_root = candidate == root_policy_path
            if ref_status == "missing":
                ref_msg = f"Wrapped server '{srv.name}' references nonexistent policy {ref_rel!r}"
            else:
                ref_msg = f"Referenced policy {ref_rel} is invalid: {ref_err}"
            invalid_ref_policies.setdefault(
                f"path:{candidate.as_posix()}",
                (ref_rel, ref_msg, is_root),
            )

    lock_rel_cfg = policy_dict.get("lockfile") if isinstance(policy_dict, dict) else None
    lock_path, lock_rel = _resolve_contained_path(base_dir, lock_rel_cfg, "mcpgov.lock.json")
    lockfile_status, lock_detail, lock_drift_sev = _inspect_lockfile(
        lock_path, ingest.servers, ingest.client_profiles
    )

    audit_rel_cfg = policy_dict.get("audit_log") if isinstance(policy_dict, dict) else None
    audit_path, audit_rel = _resolve_contained_path(base_dir, audit_rel_cfg, ".mcpgov/audit.jsonl")
    audit_log_status, audit_err = _inspect_audit_log(
        audit_path,
        base_dir=base_dir,
        policy_dict=policy_dict,
    )

    vault_rel_cfg = policy_dict.get("vault") if isinstance(policy_dict, dict) else None
    vault_path, vault_rel = _resolve_contained_path(
        base_dir, vault_rel_cfg, ".mcpgov/vault.enc.json"
    )
    vault_secrets, vault_err = _inspect_vault(vault_path)

    taint_cfg = policy_dict.get("taint") if isinstance(policy_dict, dict) else None
    taint_rel_cfg = taint_cfg.get("state_file") if isinstance(taint_cfg, Mapping) else None
    taint_path, taint_rel = _resolve_contained_path(
        base_dir, taint_rel_cfg, ".mcpgov/session_taint.json"
    )
    taint_status, taint_err = _inspect_session_taint(taint_path)

    integrity_compromised = (
        lockfile_status in {"tampered", "corrupt"}
        or audit_log_status == "tampered"
        or taint_status == "corrupt"
    )

    has_ai_surface = bool(
        ingest.servers
        or ingest.client_profiles
        or ingest.instruction_hints
        or ingest.skills
        or bundle.findings
        or integrity_compromised
        or policy_status != "missing"
    )

    issues_by_bucket: dict[str, list[DoctorIssue]] = {bucket: [] for bucket in IMPACT_BUCKETS}

    if not has_ai_surface:
        recommendations = _build_recommendations(
            has_ai_surface=False,
            score=None,
            lockfile_status=lockfile_status,
            policy_status=policy_status,
            wrapped_servers=wrapped_servers,
            total_stdio_servers=total_stdio_servers,
            audit_log_status=audit_log_status,
            taint_status=taint_status,
            issues_by_bucket=issues_by_bucket,
        )
        return DoctorReport(
            target=str(target_path),
            score=None,
            grade="N/A",
            has_ai_surface=False,
            clients_detected=clients_detected,
            servers_detected=servers_detected,
            lockfile_status=lockfile_status,
            policy_status=policy_status,
            wrapped_servers=wrapped_servers,
            total_stdio_servers=total_stdio_servers,
            vault_secrets=vault_secrets,
            audit_log_status=audit_log_status,
            taint_status=taint_status,
            issues_by_bucket=issues_by_bucket,
            recommendations=recommendations,
            skills_detected=skills_detected,
        )

    for finding in bundle.findings:
        bucket = _bucket_for_finding(finding)
        issues_by_bucket[bucket].append(
            DoctorIssue(
                bucket=bucket,
                severity=finding.severity.value,
                summary=finding.title,
                location=_format_location(finding),
                rule_id=finding.rule_id,
            )
        )

    # Posture issues and deductions
    posture_deduction = 0

    if lockfile_status == "missing":
        posture_deduction += _LOCK_MISSING_OR_DRIFT_PENALTY
        issues_by_bucket[BUCKET_RUG_PULL].append(
            DoctorIssue(
                bucket=BUCKET_RUG_PULL,
                severity="medium",
                summary=(
                    "No mcpgov.lock.json baseline found to detect tool rug-pulls or "
                    "permission drift"
                ),
                location=lock_rel,
                rule_id="MCPGOV-LOCK-MISSING",
            )
        )
    elif lockfile_status == "drifted":
        posture_deduction += _LOCK_MISSING_OR_DRIFT_PENALTY
        issues_by_bucket[BUCKET_RUG_PULL].append(
            DoctorIssue(
                bucket=BUCKET_RUG_PULL,
                severity=lock_drift_sev,
                summary=f"mcpgov.lock.json drifted ({lock_detail})",
                location=lock_rel,
                rule_id="MCPGOV-LOCK-DRIFT",
            )
        )
    elif lockfile_status in {"tampered", "corrupt"}:
        posture_deduction += _LOCK_TAMPERED_PENALTY
        issues_by_bucket[BUCKET_RUG_PULL].append(
            DoctorIssue(
                bucket=BUCKET_RUG_PULL,
                severity="critical",
                summary=f"mcpgov.lock.json {lockfile_status}: {lock_detail}",
                location=lock_rel,
                rule_id="MCPGOV-LOCK-TAMPERED",
            )
        )

    unwrapped_count = len(unwrapped_stdio)
    policy_or_wrap_gap = policy_status == "invalid" or (
        total_stdio_servers > 0 and (policy_status != "ok" or unwrapped_count > 0)
    )
    if policy_or_wrap_gap:
        posture_deduction += _POLICY_OR_WRAP_PENALTY
        if policy_status == "invalid":
            posture_deduction += _POLICY_GAMING_HIGH_PENALTY
            issues_by_bucket[BUCKET_HYGIENE].append(
                DoctorIssue(
                    bucket=BUCKET_HYGIENE,
                    severity="high",
                    summary=f"mcpgov.yaml is invalid: {policy_err}",
                    location="mcpgov.yaml",
                    rule_id="MCPGOV-POLICY-INVALID",
                )
            )
        elif total_stdio_servers > 0 and policy_status == "missing":
            issues_by_bucket[BUCKET_HYGIENE].append(
                DoctorIssue(
                    bucket=BUCKET_HYGIENE,
                    severity="medium",
                    summary="No mcpgov.yaml runtime firewall policy found for stdio MCP servers",
                    location="mcpgov.yaml",
                    rule_id="MCPGOV-POLICY-MISSING",
                )
            )
        if unwrapped_count > 0:
            first_unwrapped_loc = unwrapped_stdio[0].loc if unwrapped_stdio else ".mcp.json"
            issues_by_bucket[BUCKET_HYGIENE].append(
                DoctorIssue(
                    bucket=BUCKET_HYGIENE,
                    severity="medium",
                    summary=(
                        f"{unwrapped_count} of {total_stdio_servers} stdio MCP server(s) "
                        "not wrapped by mcpgov wrap"
                    ),
                    location=first_unwrapped_loc,
                    rule_id="MCPGOV-WRAP-MISSING",
                )
            )

    for ref_loc, ref_msg, is_root in invalid_ref_policies.values():
        if is_root and policy_status == "invalid":
            continue
        posture_deduction += _POLICY_GAMING_HIGH_PENALTY
        issues_by_bucket[BUCKET_HYGIENE].append(
            DoctorIssue(
                bucket=BUCKET_HYGIENE,
                severity="high",
                summary=ref_msg,
                location=ref_loc,
                rule_id="MCPGOV-POLICY-INVALID",
            )
        )

    for _pol_path, (pol_rel, pol_model) in valid_policies_by_path.items():
        if pol_model.taint.mode != "enforce":
            posture_deduction += _POLICY_GAMING_HIGH_PENALTY
            issues_by_bucket[BUCKET_EXFILTRATION].append(
                DoctorIssue(
                    bucket=BUCKET_EXFILTRATION,
                    severity="high",
                    summary=(
                        f"Runtime taint enforcement weakened "
                        f"(taint.mode={pol_model.taint.mode!r}; "
                        "set 'enforce' for Lethal Trifecta protection)"
                    ),
                    location=pol_rel,
                    rule_id="MCPGOV-TAINT-DISABLED",
                )
            )
        if pol_model.defaults.redact_output_secrets is False:
            posture_deduction += _POLICY_GAMING_HIGH_PENALTY
            issues_by_bucket[BUCKET_SECRETS].append(
                DoctorIssue(
                    bucket=BUCKET_SECRETS,
                    severity="high",
                    summary=(
                        "Outbound secret redaction disabled (defaults.redact_output_secrets=false)"
                    ),
                    location=pol_rel,
                    rule_id="MCPGOV-REDACT-DISABLED",
                )
            )
        if (
            pol_model.defaults.block_sampling is False
            or pol_model.defaults.block_elicitation is False
        ):
            posture_deduction += _POLICY_GAMING_REVERSE_RPC_PENALTY
            opened: list[str] = []
            if pol_model.defaults.block_sampling is False:
                opened.append("block_sampling=false")
            if pol_model.defaults.block_elicitation is False:
                opened.append("block_elicitation=false")
            issues_by_bucket[BUCKET_EXECUTION].append(
                DoctorIssue(
                    bucket=BUCKET_EXECUTION,
                    severity="high",
                    summary=(f"Reverse server->client RPC firewall weakened ({', '.join(opened)})"),
                    location=pol_rel,
                    rule_id="MCPGOV-REVERSE-RPC-OPEN",
                )
            )
        if pol_model.defaults.on_tool_hash_drift == "warn":
            posture_deduction += _POLICY_GAMING_MED_PENALTY
            issues_by_bucket[BUCKET_RUG_PULL].append(
                DoctorIssue(
                    bucket=BUCKET_RUG_PULL,
                    severity="medium",
                    summary=(
                        "Live tool-hash drift set to warn-only (defaults.on_tool_hash_drift='warn')"
                    ),
                    location=pol_rel,
                    rule_id="MCPGOV-DRIFT-WARN-ONLY",
                )
            )
        if not pol_model.defaults.deny_globs:
            posture_deduction += _POLICY_GAMING_HIGH_PENALTY
            issues_by_bucket[BUCKET_SECRETS].append(
                DoctorIssue(
                    bucket=BUCKET_SECRETS,
                    severity="high",
                    summary=(
                        "Sensitive/control-plane path deny list is empty (defaults.deny_globs=[])"
                    ),
                    location=pol_rel,
                    rule_id="MCPGOV-DENY-GLOBS-EMPTY",
                )
            )

    if audit_log_status == "tampered" or taint_status == "corrupt":
        posture_deduction += _INTEGRITY_TAMPERED_PENALTY
    if audit_log_status == "tampered":
        issues_by_bucket[BUCKET_HYGIENE].append(
            DoctorIssue(
                bucket=BUCKET_HYGIENE,
                severity="critical",
                summary=f"Runtime audit log tampered: {audit_err}",
                location=audit_rel,
                rule_id="MCPGOV-AUDIT-TAMPERED",
            )
        )
    if taint_status == "corrupt":
        issues_by_bucket[BUCKET_HYGIENE].append(
            DoctorIssue(
                bucket=BUCKET_HYGIENE,
                severity="critical",
                summary=f"Session taint state corrupt: {taint_err}",
                location=taint_rel,
                rule_id="MCPGOV-TAINT-CORRUPT",
            )
        )
    if vault_err is not None:
        issues_by_bucket[BUCKET_HYGIENE].append(
            DoctorIssue(
                bucket=BUCKET_HYGIENE,
                severity="high",
                summary=vault_err,
                location=vault_rel,
                rule_id="MCPGOV-VAULT-CORRUPT",
            )
        )

    for bucket in IMPACT_BUCKETS:
        issues_by_bucket[bucket].sort(
            key=lambda item: (
                _SEVERITY_RANK.get(item.severity, 99),
                item.rule_id,
                item.location,
                item.summary,
            )
        )

    findings_deduction = _compute_findings_deduction(bundle.findings)
    raw_score = 100 - findings_deduction - posture_deduction
    score = max(0, min(100, raw_score))

    has_critical_finding = any(f.severity is Severity.CRITICAL for f in bundle.findings)
    if has_critical_finding or integrity_compromised:
        score = min(score, _FAIL_SAFE_CAP)

    grade = _score_to_grade(score)
    recommendations = _build_recommendations(
        has_ai_surface=True,
        score=score,
        lockfile_status=lockfile_status,
        policy_status=policy_status,
        wrapped_servers=wrapped_servers,
        total_stdio_servers=total_stdio_servers,
        audit_log_status=audit_log_status,
        taint_status=taint_status,
        issues_by_bucket=issues_by_bucket,
    )

    return DoctorReport(
        target=str(target_path),
        score=score,
        grade=grade,
        has_ai_surface=True,
        clients_detected=clients_detected,
        servers_detected=servers_detected,
        lockfile_status=lockfile_status,
        policy_status=policy_status,
        wrapped_servers=wrapped_servers,
        total_stdio_servers=total_stdio_servers,
        vault_secrets=vault_secrets,
        audit_log_status=audit_log_status,
        taint_status=taint_status,
        issues_by_bucket=issues_by_bucket,
        recommendations=recommendations,
        skills_detected=skills_detected,
    )


def format_doctor_text(report: DoctorReport, *, verbose: bool = False) -> str:
    """Render a crisp, Windows-cp1252-safe human summary of a ``DoctorReport``."""
    lines: list[str] = [f"mcpgov doctor: {report.target}"]

    if not report.has_ai_surface or report.score is None:
        lines.append(
            "Score: N/A (Grade N/A) - No AI agent or MCP surface detected in this workspace."
        )
        lines.append("")
        lines.append("Next steps:")
        for idx, rec in enumerate(report.recommendations, start=1):
            lines.append(f"  {idx}. {rec}")
        return "\n".join(lines) + "\n"

    lines.append(f"Score: {report.score}/100 (Grade {report.grade})")
    clients_str = ", ".join(report.clients_detected) if report.clients_detected else "none"
    servers_str = ", ".join(report.servers_detected) if report.servers_detected else "none"
    skills_suffix = f" | {len(report.skills_detected)} skill(s)" if report.skills_detected else ""
    lines.append(
        f"Surface: {len(report.clients_detected)} client(s) [{clients_str}] | "
        f"{len(report.servers_detected)} server(s) [{servers_str}] | "
        f"Wrapped: {report.wrapped_servers}/{report.total_stdio_servers} stdio{skills_suffix}"
    )
    lines.append(
        f"Posture: lockfile={report.lockfile_status} | policy={report.policy_status} | "
        f"vault={report.vault_secrets} secret(s) | audit={report.audit_log_status} | "
        f"taint={report.taint_status}"
    )

    lines.append("")
    lines.append("Impact Summary:")
    any_issues = False
    max_per_bucket = None if verbose else 3

    for bucket in IMPACT_BUCKETS:
        bucket_issues = report.issues_by_bucket.get(bucket, [])
        if not bucket_issues:
            continue
        any_issues = True
        top_sev = bucket_issues[0].severity.upper()
        lines.append(f"  [{top_sev}] {bucket} ({len(bucket_issues)} issue(s))")
        shown = bucket_issues if max_per_bucket is None else bucket_issues[:max_per_bucket]
        for issue in shown:
            sev_tag = issue.severity.upper()
            lines.append(f"    - [{sev_tag}] {issue.rule_id}: {issue.summary} ({issue.location})")
        if max_per_bucket is not None and len(bucket_issues) > max_per_bucket:
            hidden = len(bucket_issues) - max_per_bucket
            lines.append(f"    ... +{hidden} more issue(s) (pass --verbose to list all)")

    if not any_issues:
        lines.append("  [OK] No security or posture issues detected across all 5 impact buckets.")

    lines.append("")
    lines.append("Next steps:")
    for idx, rec in enumerate(report.recommendations, start=1):
        lines.append(f"  {idx}. {rec}")

    return "\n".join(lines) + "\n"


def format_doctor_json(report: DoctorReport) -> str:
    """Render a ``DoctorReport`` as deterministic UTF-8 JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)
