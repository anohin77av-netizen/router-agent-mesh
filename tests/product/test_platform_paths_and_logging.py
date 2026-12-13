"""Unit tests for POSIX portability Level 0 helpers and guardian warning logs."""

from __future__ import annotations

import ast
import logging
from pathlib import Path

from agent_mesh.acp_client import AcpClient
from agent_mesh.agent_profiles import AgentProfile
from agent_mesh.platform_paths import app_state_dir, user_state_base
from agent_mesh.task_service import TaskService


def test_user_state_base_and_app_state_dir_windows_and_posix(tmp_path):
    assert user_state_base({"LOCALAPPDATA": str(tmp_path / "Local")}, os_name="nt") == tmp_path / "Local"
    assert user_state_base({}, os_name="nt") == Path.home() / "AppData" / "Local"

    assert user_state_base({"XDG_STATE_HOME": str(tmp_path / "xdg")}, os_name="posix") == tmp_path / "xdg"
    assert user_state_base({}, os_name="posix") == Path.home() / ".local" / "state"

    override = tmp_path / "override_state"
    resolved = app_state_dir(
        "router_agent_mesh",
        environ={"MESH_STATE_DIR": str(override), "XDG_STATE_HOME": str(tmp_path / "xdg")},
        os_name="posix",
    )
    assert resolved == override.resolve() and resolved.is_dir()

    xdg_state = app_state_dir(
        "router_agent_mesh",
        environ={"XDG_STATE_HOME": str(tmp_path / "xdg")},
        os_name="posix",
    )
    assert xdg_state == (tmp_path / "xdg" / "router_agent_mesh") and xdg_state.is_dir()


def test_guardian_control_has_no_top_level_msvcrt_import():
    src = (Path(__file__).resolve().parents[2] / "agent_mesh" / "guardian_control.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    top_imports: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            top_imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top_imports.append(node.module)
    assert "msvcrt" not in top_imports


def test_task_service_record_event_logs_warning_on_failure(tmp_path, caplog):
    ws = tmp_path / "ws"
    ws.mkdir()
    svc = TaskService(state_dir=tmp_path / "state", workspace=ws)

    def boom(**kwargs):
        raise RuntimeError("ledger write failed")

    svc.record_mesh_event = boom  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING, logger="agent_mesh.task_service"):
        svc.record_event("task-1", "turn_done", {"ok": True})
    assert any(
        rec.levelno == logging.WARNING and "failed to record legacy mesh event" in rec.message
        for rec in caplog.records
    )


def test_acp_client_logs_warning_when_guardian_complete_turn_fails(tmp_path, caplog):
    class FailingGuardian:
        def submit_frame(self, op_id, turn_id, frame):
            return {"status": "ok"}

        def read_frames(self, stream_name, from_seq=0, max_frames=50):
            return {
                "status": "ok",
                "frames": [{"seq": 0, "frame": {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}}],
            }

        def complete_turn(self, turn_id):
            raise OSError("pipe closed")

    profile = AgentProfile(id="mock_acp", transport="acp_stdio", executable="python", argv=["python", "-V"])
    client = AcpClient(profile, tmp_path / "run", workspace=tmp_path)
    client.guardian_client = FailingGuardian()

    with caplog.at_level(logging.WARNING, logger="agent_mesh.acp_client"):
        result = client._call_acp("initialize", {}, timeout_s=2.0)
    assert result == {"ok": True}
    assert any(
        rec.levelno == logging.WARNING and "guardian complete_turn failed for turn init" in rec.message
        for rec in caplog.records
    )


def test_build_release_includes_platform_paths():
    from scripts.build_mesh_release import (
        REQUIRED_SOURCE_ENTRIES,
        REQUIRED_WHEEL_MODULES,
        is_path_allowlisted,
    )

    assert (
        "agent_mesh/platform_paths.py" in REQUIRED_WHEEL_MODULES
        and "agent_mesh/platform_paths.py" in REQUIRED_SOURCE_ENTRIES
        and is_path_allowlisted("agent_mesh/platform_paths.py")
    )
