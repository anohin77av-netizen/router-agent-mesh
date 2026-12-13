"""Driver manifest registry, scanner, and rollout applier for Router Agent Mesh."""

from __future__ import annotations

from .applier import (
    apply_staged_drivers,
    rollback_drivers,
    verify_staged_drivers,
)
from .registry import (
    BUNDLED_MANIFEST_PATH,
    DriverManifestRegistry,
    deep_merge_manifest,
    validate_manifest,
)
from .scanner import (
    extract_cli_flags,
    scan_drivers,
)

__all__ = [
    "BUNDLED_MANIFEST_PATH",
    "DriverManifestRegistry",
    "apply_staged_drivers",
    "deep_merge_manifest",
    "extract_cli_flags",
    "rollback_drivers",
    "scan_drivers",
    "validate_manifest",
    "verify_staged_drivers",
]
