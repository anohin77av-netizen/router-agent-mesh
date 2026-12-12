"""Fail-closed loader for declarative CapabilityCatalog JSON files with JSON Schema validation.

Target repo path: agent_mesh/contracts/catalog_loader.py
Default catalog:  config/wp1_capability_catalog.json
Default schema:   schemas/capability_record_1.0.0.json
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
from typing import Any

from .capability_catalog import CapabilityCatalog

BUNDLED_SCHEMA_PATH = (Path(__file__).resolve().parent / "capability_record_1.0.0.json").resolve()


def _detect_default_repo_root() -> Path:
    env_root = os.environ.get("ROUTER_MESH_REPO_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    pkg_parent = Path(__file__).resolve().parents[2]
    if (pkg_parent / "config" / "wp1_capability_catalog.json").is_file():
        return pkg_parent
    try:
        spec = importlib.util.find_spec("router_mesh_extensions")
    except (ImportError, ValueError):
        spec = None
    if spec is not None and spec.origin:
        ext_root = Path(spec.origin).resolve().parents[1]
        if (ext_root / "config" / "wp1_capability_catalog.json").is_file():
            return ext_root
    cwd = Path.cwd().resolve()
    if (cwd / "config" / "wp1_capability_catalog.json").is_file():
        return cwd
    return pkg_parent


DEFAULT_REPO_ROOT = _detect_default_repo_root()
DEFAULT_CATALOG_PATH = DEFAULT_REPO_ROOT / "config" / "wp1_capability_catalog.json"
DEFAULT_SCHEMA_PATH = BUNDLED_SCHEMA_PATH

_TOP_LEVEL_KEYS = frozenset({"catalog_version", "records"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class CatalogLoadError(ValueError):
    """Raised when catalog JSON, JSON Schema, or contract validation fails."""


def _reject_non_standard_json_constant(constant: str) -> Any:
    raise CatalogLoadError(f"Non-standard JSON constant is forbidden: {constant!r}")


def _load_strict_json(path: Path, *, label: str) -> Any:
    if not path.is_file():
        raise CatalogLoadError(f"{label} file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogLoadError(f"Failed to read {label} at {path}: {exc}") from exc
    try:
        return json.loads(raw_text, parse_constant=_reject_non_standard_json_constant)
    except json.JSONDecodeError as exc:
        raise CatalogLoadError(f"Invalid JSON in {label} ({path}): {exc}") from exc


def _assert_inside_repo(path: Path, repo_root: Path, *, label: str) -> Path:
    repo_res = repo_root.expanduser().resolve(strict=True)
    path_res = path.expanduser().resolve(strict=True)
    if not path_res.is_relative_to(repo_res):
        raise CatalogLoadError(f"{label} escapes repo_root: {path_res} not under {repo_res}")
    cur = path
    while cur != repo_root and cur != cur.parent:
        if cur.is_symlink():
            target = cur.resolve()
            if not target.is_relative_to(repo_res):
                raise CatalogLoadError(f"Symlink escape detected in {label}: {cur} -> {target}")
        cur = cur.parent
    return path_res


def _format_jsonschema_errors(record_idx: int, canonical_hint: str, errors: list[Any]) -> str:
    details: list[str] = []
    for err in sorted(errors, key=lambda e: list(e.path)):
        loc = ".".join(str(part) for part in err.path) or "<root>"
        details.append(f"{loc}: {err.message}")
    return f"Record[{record_idx}] ({canonical_hint}) failed JSON Schema: " + "; ".join(details)


def compute_catalog_digest(catalog: CapabilityCatalog) -> str:
    """Compute a deterministic SHA-256 digest over catalog_version and sorted record digests."""
    material = {
        "catalog_version": catalog.catalog_version,
        "records": sorted(
            (rec.name_mapping.canonical_id, rec.schema_version, rec.schema_digest)
            for rec in catalog.records
        ),
    }
    encoded = json.dumps(
        material,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_capability_catalog(
    catalog_path: str | Path = DEFAULT_CATALOG_PATH,
    *,
    schema_path: str | Path = DEFAULT_SCHEMA_PATH,
    repo_root: str | Path | None = None,
    require_jsonschema: bool = True,
    validate_inner_schemas: bool = True,
    expected_catalog_digest: str | None = None,
) -> CapabilityCatalog:
    """Load, JSON-Schema-validate, and Pydantic-validate a CapabilityCatalog (fail-closed)."""
    cat_file = Path(catalog_path)
    sch_file = Path(schema_path)

    if repo_root is not None:
        root_path = Path(repo_root)
        cat_file = _assert_inside_repo(cat_file, root_path, label="catalog_path")
        if sch_file.expanduser().resolve() == BUNDLED_SCHEMA_PATH:
            sch_file = BUNDLED_SCHEMA_PATH
        else:
            sch_file = _assert_inside_repo(sch_file, root_path, label="schema_path")
    else:
        cat_file = cat_file.expanduser().resolve()
        sch_file = sch_file.expanduser().resolve()

    raw_catalog = _load_strict_json(cat_file, label="catalog")
    if not isinstance(raw_catalog, dict):
        raise CatalogLoadError("Catalog root must be a JSON object")

    unknown_keys = set(raw_catalog.keys()) - _TOP_LEVEL_KEYS
    if unknown_keys:
        raise CatalogLoadError(f"Unexpected top-level keys in catalog: {sorted(unknown_keys)}")

    records = raw_catalog.get("records")
    if not isinstance(records, list) or not records:
        raise CatalogLoadError("Catalog 'records' must be a non-empty JSON array")

    # Phase 1: JSON Schema Draft 2020-12 validation (record schema + inner tool schemas).
    try:
        from jsonschema import Draft202012Validator, FormatChecker, SchemaError
    except ImportError as exc:
        if require_jsonschema:
            raise CatalogLoadError(
                "jsonschema package is required for fail-closed catalog validation "
                "(install jsonschema>=4.18 or pass require_jsonschema=False explicitly)."
            ) from exc
    else:
        raw_schema = _load_strict_json(sch_file, label="capability_record schema")
        if not isinstance(raw_schema, dict):
            raise CatalogLoadError("CapabilityRecord JSON Schema must be a JSON object")
        try:
            Draft202012Validator.check_schema(raw_schema)
        except SchemaError as exc:
            raise CatalogLoadError(f"Invalid CapabilityRecord JSON Schema ({sch_file}): {exc}") from exc

        validator = Draft202012Validator(raw_schema, format_checker=FormatChecker())
        for idx, rec in enumerate(records):
            canonical_hint = (
                rec.get("name_mapping", {}).get("canonical_id", "<unknown>")
                if isinstance(rec, dict) and isinstance(rec.get("name_mapping"), dict)
                else "<unknown>"
            )
            errors = list(validator.iter_errors(rec))
            if errors:
                raise CatalogLoadError(_format_jsonschema_errors(idx, canonical_hint, errors))

            if validate_inner_schemas and isinstance(rec, dict):
                for inner_key in ("input_schema", "output_schema"):
                    inner = rec.get(inner_key)
                    try:
                        Draft202012Validator.check_schema(inner)
                    except SchemaError as exc:
                        raise CatalogLoadError(
                            f"Record[{idx}] ({canonical_hint}) has invalid {inner_key}: {exc}"
                        ) from exc

    # Phase 2: Pydantic v2 validation (computes/verifies schema_digest, invariants, unique names).
    try:
        catalog = CapabilityCatalog.model_validate(raw_catalog)
    except Exception as exc:
        raise CatalogLoadError(f"Pydantic CapabilityCatalog validation failed: {exc}") from exc

    if expected_catalog_digest is not None:
        if not _SHA256_RE.fullmatch(expected_catalog_digest):
            raise CatalogLoadError("expected_catalog_digest must be a 64-char lowercase hex SHA-256")
        actual_digest = compute_catalog_digest(catalog)
        if actual_digest != expected_catalog_digest:
            raise CatalogLoadError(
                f"Catalog digest mismatch: expected {expected_catalog_digest}, got {actual_digest}"
            )

    return catalog
