from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from agent_mesh.acp_client_tools import AcpClientTools


OPTIONS = [
    {"optionId": "allow", "kind": "allow_once"},
    {"optionId": "reject", "kind": "reject_once"},
]
CANCELLED = {"outcome": {"outcome": "cancelled"}}


def request(operation="read", **changes):
    return {"operation": operation, "requestId": "rpc-1", "options": OPTIONS, **changes}


def client(tmp_path, **kwargs):
    tools = AcpClientTools(tmp_path, **kwargs)
    tools.set_turn_context("turn-A", "task-A", "session-A")
    return tools


def test_rpc_id_in_other_session_does_not_reuse_grant(tmp_path):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read"], "auto_deny": ["write"]})
    assert tools.session_request_permission(request())["outcome"]["optionId"] == "allow"
    tools.set_turn_context("turn-B", "task-B", "session-B")
    assert tools.session_request_permission(request("write"))["outcome"]["optionId"] == "reject"


@pytest.mark.parametrize("changes", [{"operation": "write"}, {"path": "different.txt"}, {"options": OPTIONS[:1]}])
def test_same_context_id_cannot_change_request(tmp_path, changes):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read", "write"]})
    tools.session_request_permission(request())
    assert tools.session_request_permission(request(**changes)) == CANCELLED
    assert len(tools.permission_receipts) == 1


def test_duplicate_has_one_receipt_and_immutable_result(tmp_path):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read"]})
    result = tools.session_request_permission(request())
    result["outcome"]["optionId"] = "tampered"
    assert tools.session_request_permission(request())["outcome"]["optionId"] == "allow"
    assert len(tools.permission_receipts) == 1


@pytest.mark.parametrize("options", [None, [], "allow", [{"optionId": "a", "kind": "allow_always"}],
    [{"optionId": "same", "kind": "allow_once"}, {"optionId": "same", "kind": "reject_once"}]])
def test_invalid_or_non_once_options_cancel(tmp_path, options):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read"]})
    assert tools.session_request_permission(request(options=options)) == CANCELLED


def test_deny_without_reject_option_cancels(tmp_path):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read"], "auto_deny": ["read"]})
    assert tools.session_request_permission(request(options=OPTIONS[:1])) == CANCELLED


def test_request_session_cannot_override_active_context(tmp_path):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read"]})
    assert tools.session_request_permission(request(sessionId="other-session")) == CANCELLED


def test_concurrent_duplicate_creates_single_pending_permission(tmp_path):
    entered, release = threading.Event(), threading.Event()

    class Service:
        calls = 0

        def create_permission(self, **kwargs):
            self.calls += 1
            entered.set()
            release.wait(3)
            return {"permission_id": "permission"}

        def get_permission(self, permission_id):
            return {"status": "resolved", "selected_option_id": "allow"}

    service = Service()
    tools = client(tmp_path, task_service=service)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(tools.session_request_permission, request())
        try:
            assert entered.wait(2)
            assert tools.session_request_permission(request()) == CANCELLED
        finally:
            release.set()
        assert first.result()["outcome"]["optionId"] == "allow"
    assert service.calls == 1


def test_legacy_scalar_response_requires_explicit_policy(tmp_path):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read"], "legacy_permission_outcomes": True})
    assert tools.session_request_permission(request(options=None)) == {"outcome": "approve_once"}


def test_ingress_binds_real_rpc_id_and_preserves_zero(tmp_path):
    tools = client(tmp_path, permission_policy={"auto_approve": ["read", "write"]})
    def message(operation):
        return {"jsonrpc": "2.0", "id": 0, "method": "session/request_permission",
                "params": {"operation": operation, "options": OPTIONS}}
    assert tools.handle_request(message("read"))["result"]["outcome"]["optionId"] == "allow"
    assert tools.handle_request(message("write"))["result"] == CANCELLED


def test_interactive_resolution_cannot_select_always(tmp_path):
    class Service:
        def create_permission(self, **kwargs):
            return {"permission_id": "permission"}

        def get_permission(self, permission_id):
            return {"status": "resolved", "selected_option_id": "forever"}

    tools = client(tmp_path, task_service=Service())
    assert tools.session_request_permission(request(options=[*OPTIONS, {
        "optionId": "forever", "kind": "allow_always"}])) == CANCELLED


def test_context_change_while_awaiting_permission_cancels_grant(tmp_path):
    entered, release = threading.Event(), threading.Event()

    class Service:
        def create_permission(self, **kwargs):
            entered.set()
            release.wait(3)
            return {"permission_id": "permission"}

        def get_permission(self, permission_id):
            return {"status": "resolved", "selected_option_id": "allow"}

    tools = client(tmp_path, task_service=Service())
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(tools.session_request_permission, request())
        try:
            assert entered.wait(2)
            tools.set_turn_context("turn-B", "task-B", "session-B")
        finally:
            release.set()
        assert first.result() == CANCELLED
