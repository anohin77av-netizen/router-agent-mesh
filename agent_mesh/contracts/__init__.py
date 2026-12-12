"""Unified contracts package for router_v6 <-> v7."""

from .capability_catalog import (
    CapabilityCatalog,
    CapabilityRecord,
    CatalogConflictError,
    compute_capability_schema_digest,
)
from .catalog_loader import (
    CatalogLoadError,
    compute_catalog_digest,
    load_capability_catalog,
)

__all__ = [
    "CapabilityCatalog",
    "CapabilityRecord",
    "CatalogConflictError",
    "CatalogLoadError",
    "compute_capability_schema_digest",
    "compute_catalog_digest",
    "load_capability_catalog",
]
