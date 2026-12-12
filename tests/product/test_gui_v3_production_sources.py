"""Integration negatives using actual core producers, separate from browser mocks."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sqlite3
import sys
import time

from agent_mesh.gui_viewmodel import MeshGuiObserverReader
from agent_mesh.observer_runtime import PoolObservationPublisher
from agent_mesh.session_pool import AcpSessionPool


def _builder():
    source = Path(__file__).resolve().parents[2] / "scripts/acceptance/gui_core_v3_fixture.py"
    spec = importlib.util.spec_from_file_location("core_fixture_builder", source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.build_fixture


def test_real_sources_missing_incompatible_corrupt_and_empty(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    reader = MeshGuiObserverReader(state_dir=state, workspace=tmp_path / "workspace")
    # GUI never opens these as writers. Only this fixture owner changes sources.
    leases = state / "file_leases.sqlite3"
    assert reader.read_leases_page()["availability"] == "unavailable"
    with sqlite3.connect(leases) as db:
        db.execute("CREATE TABLE unrelated(x)")
    assert reader.read_leases_page()["availability"] == "incompatible_schema"
    memory = state / "memory_store.sqlite3"
    memory.write_bytes(b"not a sqlite database")
    assert reader.read_memory_summary()["availability"] == "error"


def test_real_owner_pool_transitions_to_stale_and_unavailable(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    reader = MeshGuiObserverReader(state_dir=state, workspace=tmp_path)
    assert reader.read_pool_observation()["availability"] == "unavailable"
    pool = AcpSessionPool(state, client_factory=lambda key: None)
    owner = PoolObservationPublisher(pool, state, ttl_s=0.25)
    assert owner.publish_once() is not None
    assert reader.read_pool_observation()["availability"] == "available"
    time.sleep(0.35)
    assert reader.read_pool_observation()["availability"] == "stale"


def test_fixture_build_never_overwrites_existing_evidence(tmp_path):
    import pytest
    build = _builder()
    build(tmp_path)
    with pytest.raises(FileExistsError):
        build(tmp_path)
