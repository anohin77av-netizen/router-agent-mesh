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
