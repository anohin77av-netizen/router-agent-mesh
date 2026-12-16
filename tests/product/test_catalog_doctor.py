"""Unit tests for agent_mesh doctor Capability Catalog Parity."""

from __future__ import annotations

import agent_mesh.cli as cli


def _catalog(
    total: int,
    exposed: int,
    *,
    duplicate: bool = False,
    empty_id: bool = False,
) -> dict:
    pipeline_only = total - exposed
    records = []
    for index in range(total):
        canonical_id = f"mesh.catalog.cap_{index}"
        if duplicate and index == 1:
            canonical_id = "mesh.catalog.cap_0"
        if empty_id and index == 0:
            canonical_id = ""
        records.append(
            {
                "exposure": "pipeline_only" if index < pipeline_only else "eager",
                "name_mapping": {"canonical_id": canonical_id},
            }
        )
    return {"records": records}


def test_check_catalog_accepts_wp3_43_37():
    assert cli._check_catalog(_catalog(43, 37)) == ("ok", "43/37 total/exposed")


def test_check_catalog_rejects_pre_w2_counts():
    assert cli._check_catalog(_catalog(42, 35)) == (
        "fail",
        "42/35 total/exposed (expected 43/37)",
    )
    assert cli._check_catalog(_catalog(42, 36)) == (
        "fail",
        "42/36 total/exposed (expected 43/37)",
    )


def test_check_catalog_rejects_duplicate_canonical_id():
    assert cli._check_catalog(_catalog(43, 37, duplicate=True)) == (
        "fail",
        "43/37 total/exposed (expected 43/37; duplicate/empty canonical_id)",
    )


def test_check_catalog_rejects_empty_canonical_id():
    assert cli._check_catalog(_catalog(43, 37, empty_id=True)) == (
        "fail",
        "43/37 total/exposed (expected 43/37; duplicate/empty canonical_id)",
    )
