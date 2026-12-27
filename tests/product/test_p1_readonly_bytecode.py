"""P1 tests: read-only PYTHONDONTWRITEBYTECODE propagation, fail-closed .pyc guard, runtime_anomaly_check boundary."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent_mesh import guardian
from agent_mesh.acp_client import AcpClient
from agent_mesh.agent_profiles import get_profile_by_id
from agent_mesh.authority_bridge import InMemoryV7AuthorityStore, MeshV7AuthorityBridge
from agent_mesh.contracts.capability_catalog import CapabilityCatalog
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import ContractHookRejection, GatewayContractHook
from agent_mesh.guardian import worker_env
from agent_mesh.hooks.readonly_manifest import snapshot, snapshot_trusted_git_fast
from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter
from agent_mesh.storage.ledger_init import ExecutionLedgerStore
from tests.product.test_stage3_zero_ceremony import _make_record

_RUNTIME_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["reference_root", "candidate_root", "scenario_id", "command", "watched_paths"],
    "properties": {
        "reference_root": {"type": "string"},
        "candidate_root": {"type": "string"},
        "scenario_id": {"type": "string"},
        "command": {"type": "array", "items": {"type": "string"}},
        "watched_paths": {"type": "array", "items": {"type": "string"}},
        "workspace": {"type": "string"},
    },
}


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _init_repo(tmp_path: Path, *, gitignore_pycache: bool = False) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "core.autocrlf", "false")
    (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
    if gitignore_pycache:
        (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def _make_runtime_hook(tmp_path: Path, repo: Path) -> GatewayContractHook:
    state = tmp_path / "state"
    state.mkdir()
    cat = CapabilityCatalog(
        catalog_version="3.0.0",
        records=(
            _make_record(
                "ops.runtime.anomaly_check",
                "runtime_anomaly_check",
                input_schema=_RUNTIME_SCHEMA,
            ),
        ),
    )
    ledger = ExecutionLedgerStore(state_dir=state, repo_root=repo, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.ENFORCE, v7_client=InMemoryV7AuthorityStore())
    hook = GatewayContractHook(
        catalog=cat,
        authority_bridge=bridge,
        ledger=ledger,
        reconcile_on_startup=False,
        strict_catalog=False,
    )
    hook.modular_adapters_enabled = True
    flt = PostRunEgressFilter(scripts_dir=tmp_path / "scripts", mode=AuthorityMode.ENFORCE)
    hook.post_run_filter = flt
    hook._default_stage3_post_run_filter = flt
    return hook


@pytest.mark.parametrize(
    ("clean_read_only", "allow_write"),
    [(True, False), (False, False)],
)
def test_acp_client_sets_pythondontwritebytecode_for_readonly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    clean_read_only: bool,
    allow_write: bool,
) -> None:
    captured: dict[str, Any] = {}

    class _FakeServer:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)

        def start(self) -> None:
            raise RuntimeError("stop-after-env-capture")

        def shutdown(self) -> dict[str, Any]:
            return {"cleanup_state": "verified", "complete_tree": True}

    monkeypatch.setenv("pythondontwritebytecode", "0")
    client = AcpClient(
        profile=get_profile_by_id("qwen_acp"),
        run_dir=tmp_path / "run",
        workspace=tmp_path,
        allow_write=allow_write,
        clean_read_only=clean_read_only,
    )
    with patch("agent_mesh.acp_client.GuardianControlServer", _FakeServer):
        with pytest.raises(RuntimeError, match="stop-after-env-capture"):
            client.start()

    env = captured["env"]
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert [k for k in env if k.upper() == "PYTHONDONTWRITEBYTECODE"] == ["PYTHONDONTWRITEBYTECODE"]


def test_worker_env_empty_and_guardian_readonly_bytecode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert worker_env({}) == {}
    monkeypatch.setenv("pythondontwritebytecode", "0")

    captured_envs: list[dict[str, str]] = []

    class _FakeChild:
        def __init__(self) -> None:
            from agent_mesh.process_control import current_process_identity

            self.identity = current_process_identity()

        def poll(self) -> int:
            return 0

        def close(self) -> None:
            pass

    class _FakeJob:
        def __init__(self, _name: str) -> None:
            pass

        def spawn(self, argv: list[str], *, cwd: str | None = None, env: dict[str, str], **kwargs: Any) -> _FakeChild:
            captured_envs.append(dict(env))
            return _FakeChild()

        def active_count(self) -> int:
            return 0

        def terminate(self, _code: int) -> None:
            pass

        def terminate_and_wait(self, **_kwargs: Any) -> dict[str, Any]:
            return {"cleanup_state": "verified", "complete_tree": True}

        def close(self) -> None:
            pass

    def _run_cfg(name: str, cfg: dict[str, Any]) -> dict[str, str]:
        run_dir = tmp_path / name
        run_dir.mkdir()
        guardian.atomic_json(run_dir / "spawn_argv.json", cfg)
        with patch("agent_mesh.guardian._create_containment_job", _FakeJob):
            rc = guardian.run_guardian(run_dir)
        assert rc == 0
        return captured_envs[-1]

    # clean_env=True must NOT inject PYTHONDONTWRITEBYTECODE implicitly
    clean = _run_cfg(
        "clean",
        {"argv": ["echo"], "nonce": "nonce_clean_001", "clean_env": True, "read_only": True, "env": {"PATH": os.environ.get("PATH", "")}},
    )
    assert "PYTHONDONTWRITEBYTECODE" not in clean

    # read_only=True with ambient env MUST inject PYTHONDONTWRITEBYTECODE=1
    ro = _run_cfg(
        "ro",
        {"argv": ["echo"], "nonce": "nonce_ro_000001", "clean_env": False, "read_only": True, "env": {}},
    )
    assert ro["PYTHONDONTWRITEBYTECODE"] == "1"
    assert [k for k in ro if k.upper() == "PYTHONDONTWRITEBYTECODE"] == ["PYTHONDONTWRITEBYTECODE"]

    # ROUTER_ACP_CLEAN_READONLY=1 with ambient env MUST inject PYTHONDONTWRITEBYTECODE=1
    ro_marker = _run_cfg(
        "ro_marker",
        {
            "argv": ["echo"],
            "nonce": "nonce_ro_000002",
            "clean_env": False,
            "env": {"ROUTER_ACP_CLEAN_READONLY": "1"},
        },
    )
    assert ro_marker["PYTHONDONTWRITEBYTECODE"] == "1"


def test_readonly_snapshot_stays_fail_closed_on_pyc(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, gitignore_pycache=True)
    hook = _make_runtime_hook(tmp_path, repo)
    payload = {
        "capability": "ops.runtime.anomaly_check",
        "arguments": {
            "reference_root": str(repo),
            "candidate_root": str(repo),
            "scenario_id": "s1",
            "command": ["python", "-V"],
            "watched_paths": ["."],
        },
    }
    ctx = hook.before_dispatch(
        task_id="task-pyc-guard-1",
        payload=payload,
        metadata={"worktree_path": str(repo)},
        request_sha256="1" * 64,
        canonical_payload_bytes=64,
        role="operator",
        scopes=(),
        caller="op-1",
        hop_depth=0,
        modular_call=True,
    )
    cache_dir = repo / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "mod.cpython-312.pyc").write_bytes(b"\x00\x01\x02\x03")

    res = hook.after_dispatch(
        ctx,
        gateway_record={"cancel_requested": False, "outcome": "completed"},
        result_data={
            "exitCode": 0,
            "status": "ok",
            "execution": {"complete_tree": True, "cleanup_state": "NOT_APPLICABLE", "outcome": "completed"},
        },
        error=None,
    )
    assert res is not None
    assert res.task_state == "FAILED"
    assert res.acceptance_state == "REJECTED_VERIFICATION"
    af = (res.shadow_diff or {})["anomaly_filter"]
    assert any("mod.cpython-312.pyc" in p for p in af["changed_files"])


def test_snapshot_vs_fast_git_asymmetry_on_gitignored_pyc(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, gitignore_pycache=True)
    strict_before = snapshot(str(repo))
    fast_before = snapshot_trusted_git_fast(str(repo))
    assert strict_before is not None and fast_before is not None

    cache_dir = repo / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "mod.cpython-312.pyc").write_bytes(b"\x00\x01")

    strict_after = snapshot(str(repo))
    fast_after = snapshot_trusted_git_fast(str(repo))
    assert strict_after is not None and fast_after is not None
    assert strict_before[2] != strict_after[2]
    assert fast_before[2] == fast_after[2]


def test_runtime_anomaly_check_worktree_boundary_matrix(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    hook = _make_runtime_hook(tmp_path, repo)

    base_args = {
        "reference_root": str(repo),
        "candidate_root": str(repo),
        "scenario_id": "s1",
        "command": ["python", "-V"],
        "watched_paths": ["."],
    }

    # (a) Missing both worktree_path and workspace -> WORKTREE_REQUIRED
    with pytest.raises(ContractHookRejection) as exc_a:
        hook.before_dispatch(
            task_id="rt-a",
            payload={"capability": "ops.runtime.anomaly_check", "arguments": dict(base_args)},
            metadata={},
            request_sha256="a" * 64,
            canonical_payload_bytes=64,
            role="operator",
            scopes=(),
            caller="op-1",
            hop_depth=0,
            modular_call=True,
        )
    assert exc_a.value.code == "WORKTREE_REQUIRED"

    # (b) Worker with only arguments.workspace -> WORKTREE_REQUIRED
    with pytest.raises(ContractHookRejection) as exc_b:
        hook.before_dispatch(
            task_id="rt-b",
            payload={"capability": "ops.runtime.anomaly_check", "arguments": {**base_args, "workspace": str(repo)}},
            metadata={},
            request_sha256="b" * 64,
            canonical_payload_bytes=64,
            role="worker",
            scopes=(),
            caller="w-1",
            hop_depth=0,
            modular_call=True,
        )
    assert exc_b.value.code == "WORKTREE_REQUIRED"

    # (c) Operator hop 0 with arguments.workspace inside root -> accepted
    ctx_c = hook.before_dispatch(
        task_id="rt-c",
        payload={"capability": "ops.runtime.anomaly_check", "arguments": {**base_args, "workspace": str(repo)}},
        metadata={},
        request_sha256="c" * 64,
        canonical_payload_bytes=64,
        role="operator",
        scopes=(),
        caller="op-1",
        hop_depth=0,
        modular_call=True,
    )
    assert ctx_c.worktree_path == str(repo.resolve())

    # (d) Operator hop 0 with metadata.worktree_path only -> workspace injected
    payload_d = {"capability": "ops.runtime.anomaly_check", "arguments": dict(base_args)}
    ctx_d = hook.before_dispatch(
        task_id="rt-d",
        payload=payload_d,
        metadata={"worktree_path": str(repo)},
        request_sha256="d" * 64,
        canonical_payload_bytes=64,
        role="operator",
        scopes=(),
        caller="op-1",
        hop_depth=0,
        modular_call=True,
    )
    assert ctx_d.worktree_path == str(repo.resolve())
    assert payload_d["arguments"]["workspace"] == str(repo.resolve())

    # (e) Out-of-root workspace -> WORKTREE_SCOPE_FORBIDDEN
    with pytest.raises(ContractHookRejection) as exc_e:
        hook.before_dispatch(
            task_id="rt-e",
            payload={"capability": "ops.runtime.anomaly_check", "arguments": {**base_args, "workspace": str(outside)}},
            metadata={},
            request_sha256="e" * 64,
            canonical_payload_bytes=64,
            role="operator",
            scopes=(),
            caller="op-1",
            hop_depth=0,
            modular_call=True,
        )
    assert exc_e.value.code == "WORKTREE_SCOPE_FORBIDDEN"
