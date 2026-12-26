"""Everyday agent scripts still pass on their own; anything that could do more goes to review."""

import json
from pathlib import Path

import pytest

from agent_mesh.acp_contract_guard import evaluate_acp_permission

CASES = json.loads(Path(__file__).with_name("permission_cases.json").read_text(encoding="utf-8"))
WORK, DANGER = CASES["WORK"], CASES["DANGER"]


def decide(tmp_path, script):
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "tests").mkdir(exist_ok=True)
    command = f"pwsh -NoProfile -Command '{script}'"
    return str(evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": command}}},
        workspace=tmp_path, allowed_change_scope=("*",)))


@pytest.mark.parametrize("script", WORK)
def test_everyday_work_is_approved(tmp_path, script):
    assert "allow_once" in decide(tmp_path, script)


@pytest.mark.parametrize("script", DANGER)
def test_anything_more_goes_to_review(tmp_path, script):
    assert "allow" not in decide(tmp_path, script)


def test_foreach_victim_variable_is_hard_rejected(tmp_path):
    command = "pwsh -NoProfile -Command '$victim=''src''; foreach ($d in @(''.pytest_x'')) { Remove-Item -LiteralPath $victim -Recurse -Force }'"
    res = evaluate_acp_permission(
        {"toolCall": {"kind": "execute", "rawInput": {"command": command}}},
        workspace=tmp_path, allowed_change_scope=("*",),
    )
    assert res.action == "reject_once"
