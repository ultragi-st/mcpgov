"""mcpgov: Offline MCP & AI agent least-privilege governance engine."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcpgov.models import (
        ArtifactDigest,
        ArtifactKind,
        AssessmentStatus,
        AuditBundle,
        Capability,
        ClientKind,
        ClientPermissionProfile,
        ConfigScope,
        ControlAssessment,
        ControlRef,
        Finding,
        FlowEdge,
        Framework,
        InstructionFindingHint,
        MatchKind,
        McpServerSpec,
        NormalizedPermissionRule,
        ObligationType,
        PermissionDecision,
        PermissionSurface,
        RiskClass,
        SandboxPosture,
        Severity,
        ToolAnnotationHint,
        TransportKind,
    )

__version__ = "0.5.0"

__all__ = [
    "ArtifactDigest",
    "ArtifactKind",
    "AssessmentStatus",
    "AuditBundle",
    "Capability",
    "ClientKind",
    "ClientPermissionProfile",
    "ConfigScope",
    "ControlAssessment",
    "ControlRef",
    "Finding",
    "FlowEdge",
    "Framework",
    "InstructionFindingHint",
    "MatchKind",
    "McpServerSpec",
    "NormalizedPermissionRule",
    "ObligationType",
    "PermissionDecision",
    "PermissionSurface",
    "RiskClass",
    "SandboxPosture",
    "Severity",
    "ToolAnnotationHint",
    "TransportKind",
    "__version__",
]

_LAZY_MODEL_EXPORTS: frozenset[str] = frozenset(name for name in __all__ if name != "__version__")


def __getattr__(name: str) -> Any:
    if name in _LAZY_MODEL_EXPORTS:
        models_mod = importlib.import_module("mcpgov.models")
        value = getattr(models_mod, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
