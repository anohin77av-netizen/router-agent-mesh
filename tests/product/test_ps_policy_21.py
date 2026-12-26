"""Static decision tests. Script strings are never sent to a shell."""
import json

import pytest

from agent_mesh.acp_client import AcpClient
from agent_mesh.acp_client_tools import AcpClientTools, _permission_metrics
from agent_mesh.acp_contract_guard import evaluate_acp_permission
from agent_mesh.agent_profiles import get_profile_by_id

OPTIONS = [{"optionId": "yes", "kind": "allow_once"}, {"optionId": "no", "kind": "reject_once"}]


def request(script):
    return {"toolCall": {"kind": "execute", "rawInput": {
        "command": f"pwsh -NoProfile -Command '{script}'"}}, "options": OPTIONS}


def decide(root, script, **policy):
    return evaluate_acp_permission(request(script), workspace=root, allowed_change_scope=("*",), **policy)


@pytest.mark.parametrize("script", [
    "git status # check", "git status # состояние проекта", "git status; git diff --stat # v1.2",
    'Write-Output "Привет — мир"; git status', 'Write-Output "A – B"; git status',
    'rg "a — b" src', 'pytest -q tests # quick',
])
def test_notes_only_in_balanced(tmp_path, script):
    assert decide(tmp_path, script).action == "allow_once"
    assert decide(tmp_path, script, script_policy="strict").action == "escalate"


@pytest.mark.parametrize("script", [
    "git status # note\ngit status", "git status # note\rgit status", "git status # '",
    "git status # text | more", "git status # text; more", "git status # text\u2028next",
    'Write-Output "open', "git status —short", "git status “note”", "# only",
    "git status # note\nunknown", 'Write-Output "A — $other"', "git status #\x00",
])
def test_ambiguous_never_granted(tmp_path, script):
    assert decide(tmp_path, script).action != "allow_once"


@pytest.mark.parametrize("prefix", ["python -m pytest", "pytest"])
@pytest.mark.parametrize("tail", [
    "-o", "-o custom_key=value", "-o addopts=verbose", "-o log_file=test.log",
    "-o cache_dir=tmp", "-o pythonpath=src", "-o testpaths=tests",
    "-o console_output_style=other", "-o console_output_style=count -o custom_key=1",
    "--maxfail", "-k", "-m", "--tb=unknown", "--maxfail=bad",
])
def test_pytest_unknown_settings_require_review(tmp_path, prefix, tail):
    assert decide(tmp_path, f"{prefix} {tail}", allow_empty_addopts=True).action != "allow_once"


@pytest.mark.parametrize("prefix", ["python -m pytest", "pytest"])
def test_explicit_opt_in_and_slot(tmp_path, prefix):
    script = f"{prefix} -o addopts= tests"
    assert decide(tmp_path, script).action != "allow_once"
    assert decide(tmp_path, script, allow_empty_addopts="true").action != "allow_once"
    assert decide(tmp_path, script, allow_empty_addopts=True, script_policy="strict").action != "allow_once"
    yes = decide(tmp_path, script, allow_empty_addopts=True)
    assert yes.action == "allow_once" and yes.requires_mk3_slot
    display = decide(tmp_path, f'{prefix} -o "console_output_style=classic" --tb=short tests # ok')
    assert display.action == "allow_once" and display.requires_mk3_slot


@pytest.mark.parametrize("command", ["cmd /c 'git status # note'", "git status; git diff # note",
                                      ["pwsh", "-Command", "'git status # note'"]])
def test_no_comment_exception_for_other_forms(tmp_path, command):
    data = request("")
    data["toolCall"]["rawInput"]["command"] = command
    assert evaluate_acp_permission(data, workspace=tmp_path, allowed_change_scope=("*",)).action != "allow_once"


def test_scope_and_hard_rejections(tmp_path):
    assert evaluate_acp_permission(request("git status # note"), workspace=tmp_path).action != "allow_once"
    assert decide(tmp_path, "git status # note", script_policy="missing").action == "escalate"
    assert decide(tmp_path, "Get-Content .env # note").action == "reject_once"
    assert decide(tmp_path, "git status # note").requires_mk3_slot is False


def test_only_host_policy_can_enable_empty_addopts(tmp_path):
    data = request("pytest -o addopts= tests")
    data["allow_empty_addopts"] = True
    data["_meta"] = {"allow_empty_addopts": True}
    op = json.dumps(data["toolCall"], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    client = AcpClientTools(tmp_path, allowed_change_scope=("*",),
                            permission_policy={"use_structured_evaluator": True, "auto_approve": [op]})
    assert client.session_request_permission(data)["outcome"]["optionId"] == "no"
    client.permission_policy.update(allow_empty_addopts=True)
    assert client.session_request_permission(data)["outcome"]["optionId"] == "yes"
    data["_meta"] = {"antigravity": {"autoReview": {"escalated": True}}}
    assert client.session_request_permission(data)["outcome"]["optionId"] == "no"


def test_local_callback_timing(tmp_path):
    class Service:
        def create_permission(self, **kwargs):
            return {"permission_id": "id"}

        def get_permission(self, perm):
            return {"status": "resolved", "selected_option_id": "no"}

    client = AcpClient(profile=get_profile_by_id("qwen_acp"), run_dir=tmp_path, workspace=tmp_path)
    client.tools.permission_policy = {"use_structured_evaluator": True}
    client.tools.allowed_change_scope = ("*",)
    client.tools.task_service = Service()
    for i, script in enumerate(["git status # marker123", "pytest -o addopts= tests"]):
        response = client._handle_callback({"id": i, "method": "session/request_permission", "params": request(script)})
        assert "permission_timing" not in repr(response)
        assert _permission_metrics.get() is None
    text = (tmp_path / "client_callbacks.jsonl").read_text()
    assert "marker123" not in text
    auto, manual = [json.loads(line)["permission_timing"] for line in text.splitlines()]
    assert auto["evaluation"] == "allow_once" and auto["evaluation_ms"] >= 0 and "review_ms" not in auto
    assert manual["evaluation"] == "escalate" and manual["review_ms"] >= 0
