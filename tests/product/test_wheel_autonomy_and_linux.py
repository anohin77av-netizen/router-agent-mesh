"""PR 3 tests: standalone wheel autonomy (no router_shared / unittest.mock in runtime)
and Linux/POSIX + Windows cross-platform path defaults. Note: cursor is untouched.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from agent_mesh import gdrive_inbox_exchange as gdrive_mod
from agent_mesh import router_test_backend as rtb
from agent_mesh import session_pool as sp


def test_router_test_backend_has_zero_router_shared_imports() -> None:
    assert rtb.__file__ is not None
    tree = ast.parse(Path(rtb.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("router_shared")
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("router_shared")


def test_repository_tree_digest_is_deterministic_and_skips_git(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.py").write_text("y = 2\n", encoding="utf-8")

    d1 = rtb.repository_tree_digest(tmp_path)
    assert len(d1) == 64

    # Changing .git must not affect workspace tree digest
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/other\n", encoding="utf-8")
    assert rtb.repository_tree_digest(tmp_path) == d1

    # Changing tracked/source file must change digest
    (tmp_path / "sub" / "b.py").write_text("y = 3\n", encoding="utf-8")
    assert rtb.repository_tree_digest(tmp_path) != d1


def test_resolve_router_mcp_url_respects_env_and_explicit(monkeypatch) -> None:
    monkeypatch.delenv("ROUTER_MCP_URL", raising=False)
    assert rtb.resolve_router_mcp_url() == "http://127.0.0.1:8766/mcp"
    monkeypatch.setenv("ROUTER_MCP_URL", "http://127.0.0.1:9999/mcp")
    assert rtb.resolve_router_mcp_url() == "http://127.0.0.1:9999/mcp"
    assert rtb.resolve_router_mcp_url("http://127.0.0.1:7777/mcp") == "http://127.0.0.1:7777/mcp"


def test_session_pool_has_no_unittest_mock_import_and_handles_real_and_mock_clients() -> None:
    assert sp.__file__ is not None
    tree = ast.parse(Path(sp.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("unittest")
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("unittest")

    assert sp._is_pooled_client_alive(None) is False
    # Unconfigured MagicMock has no guardian_client in vars() -> alive
    assert sp._is_pooled_client_alive(MagicMock()) is True

    # Real client with healthy guardian
    healthy_client = SimpleNamespace(guardian_client=SimpleNamespace(inspect=lambda: {"status": "ok", "active_processes": 1}))
    assert sp._is_pooled_client_alive(healthy_client) is True

    # Real client with quarantined or dead guardian
    dead_client = SimpleNamespace(guardian_client=SimpleNamespace(inspect=lambda: {"status": "ok", "active_processes": 0}))
    assert sp._is_pooled_client_alive(dead_client) is False

    quarantined_client = SimpleNamespace(guardian_client=SimpleNamespace(inspect=lambda: {"quarantined": True}))
    assert sp._is_pooled_client_alive(quarantined_client) is False


def test_gdrive_default_drive_root_is_cross_platform() -> None:
    env_override = gdrive_mod.default_drive_root({"MESH_GDRIVE_ROOT": "/mnt/gdrive/argon"}, os_name="posix")
    assert env_override == Path("/mnt/gdrive/argon")

    posix_default = gdrive_mod.default_drive_root({}, os_name="posix")
    assert posix_default == Path.home() / "router_v6_argon"

    win_default = gdrive_mod.default_drive_root({}, os_name="nt")
    assert str(win_default).endswith("router_v6_argon")
