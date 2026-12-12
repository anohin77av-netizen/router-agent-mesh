from concurrent.futures import ThreadPoolExecutor

from agent_mesh.task_store import TaskBook


def test_owner_and_execution_claim_survive_restart(tmp_path):
    path = tmp_path / "tasks.sqlite3"
    first = TaskBook(path)
    assert first.register_queued("same", "owner-a")[0] == "created"
    assert first.claim_execution("same")
    second = TaskBook(path)
    assert second.register_queued("same", "owner-b")[0] == "conflict"
    assert second.register_queued("same", "owner-a")[0] == "exists"
    assert not second.claim_execution("same")
    assert second.owner_of("same") == "owner-a"


def test_independent_connections_only_one_claim(tmp_path):
    path = tmp_path / "tasks.sqlite3"
    a, b = TaskBook(path), TaskBook(path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda n: (a if n % 2 else b).register_queued("one", str(n))[0], range(8)))
    assert outcomes.count("created") == 1
    assert outcomes.count("conflict") == 7


def test_unknown_cancel_never_marks_stop_confirmed():
    book = TaskBook()
    book.create_queued("a", "owner")
    assert book.claim_execution("a")
    book.request_cancel("a")
    result = book.mark_canceled("a")
    assert result["status"]["state"] == "cancel_unconfirmed"
    assert result["cleanup_state"] == "unknown"
    assert not result["stop_confirmed"]


def test_late_cancel_cannot_replace_completed_outcome():
    book = TaskBook()
    book.create_queued("a", "owner")
    assert book.claim_execution("a")
    book.finish("a", state="completed", artifact={"exitCode": 0, "execution": {
        "outcome": "completed", "cleanup_state": "verified", "complete_tree": True}},
        transport_status="ok", cli_exit=0, envelope_valid=True, error_cause=None)
    assert not book.request_cancel("a")
    result = book.mark_canceled("a")
    assert result["status"]["state"] == "completed"
    assert result["cli_exit"] == 0
    assert result["cancel_requested"]


def test_result_record_without_cleanup_proof_is_unconfirmed():
    book = TaskBook()
    book.create_queued("a", "owner")
    book.claim_execution("a")
    book.request_cancel("a")
    result = book.finish("a", state="canceled", artifact={"execution": {
        "outcome": "canceled", "cleanup_state": "unknown", "complete_tree": False}},
        transport_status="ok", cli_exit=130, envelope_valid=True, error_cause=None)
    assert result["status"]["state"] == "cancel_unconfirmed"
    assert result["outcome"] is None
    assert not result["stop_confirmed"]


def test_cancel_before_execution_is_a_no_launch_proof():
    book = TaskBook()
    book.create_queued("a", "owner")
    assert not book.request_cancel("a")
    assert not book.claim_execution("a")
    assert book.get("a")["status"]["state"] == "canceled"
    assert book.get("a")["stop_confirmed"]
