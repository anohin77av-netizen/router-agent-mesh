"""READ_ONLY post-run guard: fail-closed pre/post worktree snapshot delta."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent_mesh.authority_bridge import InMemoryV7AuthorityStore, MeshV7AuthorityBridge
from agent_mesh.contracts.capability_catalog import CapabilityCatalog
from agent_mesh.contracts.execution_contracts import AuthorityMode
from agent_mesh.gateway_contract_hook import GatewayContractHook
from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter
from agent_mesh.storage.ledger_init import ExecutionLedgerStore
from tests.product.test_stage3_zero_ceremony import _make_record

_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["path"],
    "properties": {"path": {"type": "string"}, "workspace": {"type": "string"}},
}


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _init_repo(tmp_path: Path, *, dirty: bool) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "core.autocrlf", "false")
    (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "mod.py")
    _git(repo, "commit", "-q", "-m", "init")
    if dirty:
        (repo / "mod.py").write_text("x = 2\n", encoding="utf-8")
        (repo / "notes.txt").write_text("untracked\n", encoding="utf-8")
    return repo


def _make_hook(tmp_path: Path, repo: Path) -> tuple[GatewayContractHook, PostRunEgressFilter]:
    state = tmp_path / "state"
    state.mkdir()
    cat = CapabilityCatalog(
        catalog_version="3.0.0",
        records=(_make_record("code.tests.run", "code_test_runner", input_schema=_SCHEMA),),
    )
    ledger = ExecutionLedgerStore(state_dir=state, repo_root=repo, auto_init=True)
    bridge = MeshV7AuthorityBridge(mode=AuthorityMode.ENFORCE, v7_client=InMemoryV7AuthorityStore())
    hook = GatewayContractHook(
        catalog=cat, authority_bridge=bridge, ledger=ledger, reconcile_on_startup=False,
        strict_catalog=False,
    )
    hook.modular_adapters_enabled = True
    flt = PostRunEgressFilter(scripts_dir=tmp_path / "scripts", mode=AuthorityMode.ENFORCE)
    hook.post_run_filter = flt
    hook._default_stage3_post_run_filter = flt
    return hook, flt


def _run(hook: GatewayContractHook, repo: Path, *, payload: dict[str, Any], modular: bool, rogue=None):
    ctx = hook.before_dispatch(
        task_id=f"task-ro-{abs(hash(str(payload))) % 10**8}",
        payload=payload,
        metadata={"worktree_path": str(repo)},
        request_sha256="e" * 64,
        canonical_payload_bytes=64,
        role="operator",
        scopes=(),
        caller="op-1",
        hop_depth=0,
        modular_call=modular,
    )
    if rogue is not None:
        rogue()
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
    return ctx, res


def _ro_payload() -> dict[str, Any]:
    return {"capability": "code.tests.run", "arguments": {"path": "tests/a.py"}}


@pytest.mark.parametrize("dirty", [False, True])
def test_readonly_unchanged_worktree_skips_full_filter(tmp_path: Path, dirty: bool) -> None:
    repo = _init_repo(tmp_path, dirty=dirty)
    hook, flt = _make_hook(tmp_path, repo)
    with patch.object(flt, "evaluate", wraps=flt.evaluate) as ev:
        ctx, res = _run(hook, repo, payload=_ro_payload(), modular=True)
    assert ctx.pre_worktree_snapshot is not None
    assert ev.call_count == 0
    assert res.task_state == "ACCEPTED"
    assert res.acceptance_state == "ACCEPTED"


@pytest.mark.parametrize("dirty", [False, True])
def test_readonly_mutation_is_rejected(tmp_path: Path, dirty: bool) -> None:
    repo = _init_repo(tmp_path, dirty=dirty)
    hook, _ = _make_hook(tmp_path, repo)

    def rogue() -> None:
        if dirty:  # modify the ALREADY-dirty file: only the content digest changes
            (repo / "mod.py").write_text("x = 3\n", encoding="utf-8")
        else:
            (repo / "evil.py").write_text("import os\n", encoding="utf-8")

    ctx, res = _run(hook, repo, payload=_ro_payload(), modular=True, rogue=rogue)
    assert res.task_state == "FAILED"
    assert res.acceptance_state == "REJECTED_VERIFICATION"
    transitions = hook.ledger.get_state_transitions(entity_type="attempt", entity_id=str(ctx.attempt_id))
    assert transitions and transitions[-1]["reason_code"] == "ANOMALY_FILTER_POLICY_DENIED"
    af = (res.shadow_diff or {})["anomaly_filter"]
    assert af["policy_denied"] is True
    assert af["verdict"] == "FAIL"
    assert af["changed_files"] == (["mod.py"] if dirty else ["evil.py"])
    assert af["checks"][0]["gate"] == "readonly_worktree_guard"


def test_uncatalogued_capability_never_skips_worktree_filter(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, dirty=False)
    hook, flt = _make_hook(tmp_path, repo)
    with patch.object(flt, "evaluate", wraps=flt.evaluate) as ev:
        ctx, _ = _run(hook, repo, payload={"skill": "legacy_probe", "argv": ["echo"]}, modular=False)
    assert ctx.capability is None
    assert ctx.pre_worktree_snapshot is None
    assert ev.call_count == 1
    assert ev.call_args.kwargs["worktree_path"] == str(repo)


def test_semantic_git_index_digest_ignores_stat_cache_and_catches_staged_changes(tmp_path: Path) -> None:
    import hashlib
    from agent_mesh.hooks.readonly_manifest import _semantic_git_index_digest

    repo = _init_repo(tmp_path, dirty=False)
    idx = repo / ".git" / "index"
    raw = idx.read_bytes()
    d0 = _semantic_git_index_digest(raw)
    assert d0 is not None and len(d0) == 64

    # Corrupt checksum -> fail closed (None)
    corrupt = bytearray(raw)
    corrupt[-1] ^= 0xFF
    assert _semantic_git_index_digest(bytes(corrupt)) is None

    # Stat-cache refresh (ctime_ns mutation with valid SHA-1) -> same semantic digest
    stat_mod = bytearray(raw[:-20])
    stat_mod[12 + 4] ^= 0x01
    stat_full = bytes(stat_mod) + hashlib.sha1(stat_mod).digest()
    assert _semantic_git_index_digest(stat_full) == d0

    # Index-only flag mutations (--assume-unchanged / --skip-worktree) -> MUST differ
    _git(repo, "update-index", "--assume-unchanged", "mod.py")
    assert _semantic_git_index_digest(idx.read_bytes()) != d0
    _git(repo, "update-index", "--no-assume-unchanged", "mod.py")
    assert _semantic_git_index_digest(idx.read_bytes()) == d0

    _git(repo, "update-index", "--skip-worktree", "mod.py")
    assert _semantic_git_index_digest(idx.read_bytes()) != d0
    _git(repo, "update-index", "--no-skip-worktree", "mod.py")
    assert _semantic_git_index_digest(idx.read_bytes()) == d0

    # Real staged file addition -> MUST differ and MUST be rejected by read-only guard
    hook, _ = _make_hook(tmp_path, repo)

    def stage_change() -> None:
        (repo / "staged.py").write_text("y = 1\n", encoding="utf-8")
        _git(repo, "add", "staged.py")

    _ctx, res = _run(hook, repo, payload=_ro_payload(), modular=True, rogue=stage_change)
    assert res.task_state == "FAILED"
    assert res.acceptance_state == "REJECTED_VERIFICATION"


def test_linked_worktree_stat_cache_refresh_allowed_real_staged_denied(tmp_path: Path) -> None:
    import hashlib

    repo = _init_repo(tmp_path, dirty=False)
    wt = repo / ".worktrees" / "T_idx_test"
    wt.parent.mkdir(exist_ok=True)
    _git(repo, "worktree", "add", "--detach", str(wt), "HEAD")
    hook, _ = _make_hook(tmp_path, repo)
    idx = repo / ".git" / "worktrees" / "T_idx_test" / "index"

    def refresh_stat_cache_only() -> None:
        raw = idx.read_bytes()
        body = bytearray(raw[:-20])
        body[12 + 4] ^= 0x01  # ctime_ns in entry 0
        idx.write_bytes(bytes(body) + hashlib.sha1(body).digest())

    ctx = hook.before_dispatch(
        task_id="task-ro-wt-stat",
        payload=_ro_payload(),
        metadata={"worktree_path": str(wt)},
        request_sha256="e" * 64,
        canonical_payload_bytes=64,
        role="operator",
        scopes=(),
        caller="op-1",
        hop_depth=0,
        modular_call=True,
    )
    refresh_stat_cache_only()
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
    assert res is not None and res.acceptance_state == "ACCEPTED"


def test_volatile_tool_caches_excluded_other_data_files_guarded(tmp_path: Path) -> None:
    from agent_mesh.hooks.readonly_manifest import snapshot

    repo = _init_repo(tmp_path, dirty=False)
    data_dir = repo / "data"
    data_dir.mkdir()
    (data_dir / "code_index.db").write_bytes(b"v1")
    (data_dir / "code_index.db-wal").write_bytes(b"wal1")
    (data_dir / "code_index.db-shm").write_bytes(b"shm1")
    (data_dir / "code_index.db-journal").write_bytes(b"j1")
    (data_dir / "other.db").write_bytes(b"keep")
    ruff_dir = repo / ".ruff_cache" / "0.15"
    ruff_dir.mkdir(parents=True)
    (ruff_dir / "abc").write_text("1", encoding="utf-8")

    before = snapshot(str(repo))
    assert before is not None and before[1] == "manifest-v1"

    # Mutating semantic index SQLite files and .ruff_cache must not break read-only snapshot.
    (data_dir / "code_index.db").write_bytes(b"v2-longer")
    (data_dir / "code_index.db-wal").unlink()
    (ruff_dir / "xyz").write_text("2", encoding="utf-8")
    assert snapshot(str(repo)) == before

    # Other files under data/ remain strictly hashed.
    (data_dir / "other.db").write_bytes(b"tampered")
    assert snapshot(str(repo)) != before


def test_extract_task_failure_detail_surfaces_readonly_worktree_guard_over_pass() -> None:
    from agent_mesh.router_bus_mcp import _extract_task_failure_detail

    reason = "Worktree changed during READ_ONLY call code.tests.run (author unknown): foo.py"
    failure_data = {
        "error_cause": "verification_rejected:REJECTED_VERIFICATION",
        "tool_result": {
            "status": "success",
            "verification_result": {"gate_outcome": "PASS", "disposition": "PASS"},
        },
        "wp1_contract": {
            "shadow_diff": {
                "anomaly_filter": {
                    "verdict": "FAIL",
                    "policy_denied": True,
                    "checks": [
                        {
                            "gate": "readonly_worktree_guard",
                            "verdict": "FAIL",
                            "reasons": [reason],
                        }
                    ],
                    "reasons": [reason],
                }
            }
        },
    }
    code, msg = _extract_task_failure_detail(failure_data, "failed")
    assert code == "READONLY_WORKTREE_GUARD"
    assert "Worktree changed during READ_ONLY call" in msg
    assert "foo.py" in msg


def test_extract_task_failure_detail_preserves_inner_reject() -> None:
    from agent_mesh.router_bus_mcp import _extract_task_failure_detail

    failure_data = {
        "error_cause": "verification_rejected:REJECTED_VERIFICATION",
        "tool_result": {
            "status": "failed",
            "verification_result": {"gate_outcome": "REJECT", "disposition": "FAIL"},
        },
        "wp1_contract": {
            "shadow_diff": {
                "anomaly_filter": {
                    "verdict": "FAIL",
                    "policy_denied": False,
                    "checks": [],
                    "reasons": [],
                }
            }
        },
    }
    code, msg = _extract_task_failure_detail(failure_data, "failed")
    assert code == "REJECT"
    assert "outcome=REJECT" in msg
