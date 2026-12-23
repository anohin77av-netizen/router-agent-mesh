"""Regression and performance tests for T_20261108_bus_stability_perf (RC-A1..RC-D2)."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from agent_mesh.cli import main as cli_main
from agent_mesh.observer_runtime import PoolObservationPublisher
from agent_mesh.session_pool import AcpSessionPool, SessionPoolKey
from agent_mesh.task_store import SCHEMA_VERSION, TaskBook, _backup_and_migrate_db
from agent_mesh.windows_job import WindowsJob


def _make_key(ws: Path, owner: str = "op1") -> SessionPoolKey:
    return SessionPoolKey(
        owner_key=owner,
        role="operator",
        profile_id="agy",
        profile_revision="1",
        canonical_workspace=str(ws),
        model_config_digest="m1",
        policy_digest="p1",
    )


@pytest.mark.windows_only
def test_rc_a1_a2_cli_flags_before_subcommand_and_exec_bytes(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    st = tmp_path / "state"

    rc = cli_main(["--workspace", str(ws), "--state-dir", str(st), "init"])
    assert rc == 0
    assert (st / "gateway_tokens.json").exists()

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_mesh.cli",
            "--workspace",
            str(ws),
            "--state-dir",
            str(st),
            "exec",
            "--deadline",
            "30",
            "--",
            sys.executable,
            "-c",
            "print(42)",
        ],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "42"




def test_rc_b1_session_pool_evict_queue_guard_and_shutdown_guard(tmp_path: Path):
    closed_outside_lock = []

    class DummyClient:
        def start(self):
            pass

        def close(self):
            # Must not be called while pool._lock is held by evict_idle
            closed_outside_lock.append(True)
            return {"cleanup_state": "verified", "complete_tree": True}

    pool = AcpSessionPool(tmp_path / "pool_state", client_factory=lambda k: DummyClient(), idle_timeout_s=0.01)
    key = _make_key(tmp_path)

    with pool.acquire(key):
        pass

    slot = pool.get_slot(key)
    assert slot is not None
    # Simulate a waiting caller in queue: evict_idle must NOT evict
    slot.queue_size = 1
    time.sleep(0.02)
    assert pool.evict_idle() == []
    slot.queue_size = 0

    assert pool.evict_idle() == [key]
    assert closed_outside_lock == [True]

    pool.shutdown()
    with pytest.raises(RuntimeError, match="shut down"):
        with pool.acquire(key):
            pass


def test_rc_b1_session_pool_exception_marks_slot_dead(tmp_path: Path):
    class DummyClient:
        def start(self):
            pass

        def close(self):
            return {"cleanup_state": "verified", "complete_tree": True}

    pool = AcpSessionPool(tmp_path / "pool_state2", client_factory=lambda k: DummyClient())
    key = _make_key(tmp_path)
    with pytest.raises(ValueError, match="turn boom"):
        with pool.acquire(key):
            raise ValueError("turn boom")
    assert pool.get_slot(key) is None


def test_rc_b2_observer_cleans_tmp_on_replace_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    pool = AcpSessionPool(tmp_path / "obs_state")
    pub = PoolObservationPublisher(pool, tmp_path / "obs_state")

    orig_replace = Path.replace

    def fail_replace(self: Path, target: Path):
        raise PermissionError("WinError 5 simulated")

    monkeypatch.setattr(Path, "replace", fail_replace)
    assert pub.publish_once() is None
    monkeypatch.setattr(Path, "replace", orig_replace)

    out_dir = tmp_path / "obs_state" / "observer" / "pools"
    assert list(out_dir.glob("*.tmp")) == []


def test_rc_c2_windows_job_clears_stale_error_already_exists():
    if not hasattr(ctypes, "windll"):
        pytest.skip("Windows only")
    ctypes.windll.kernel32.SetLastError(183)  # ERROR_ALREADY_EXISTS stale in thread TEB
    job = WindowsJob(f"Local\\RouterMeshStaleErr_{int(time.time()*1000)}")
    try:
        assert job.active_count() == 0
    finally:
        job.close()


def test_rc_d1_task_store_closes_connections_and_atomic_set_attempt(tmp_path: Path):
    db_file = tmp_path / "tasks.sqlite3"
    book = TaskBook(db_file)
    book.create_queued("t1", "owner1")
    book.set_attempt("t1", {"nonce": "n1", "job_name": "j1", "version": 1})
    assert len(book.all()) == 1
    # On Windows, unclosed sqlite3 connections prevent unlinking the file
    db_file.unlink()
    assert not db_file.exists()


def test_rc_d1_migration_sets_schema_version_last(tmp_path: Path):
    db_file = tmp_path / "legacy.sqlite3"
    with closing_conn(db_file) as db:
        db.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT NOT NULL)")
        db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, task_id TEXT, session_id TEXT, event_type TEXT, payload TEXT, created_at REAL)")
        db.execute("INSERT INTO events VALUES (1, 't1', 's1', 'k1', '{}', 1.0)")
        db.commit()

    _backup_and_migrate_db(db_file)
    with closing_conn(db_file) as db:
        ver = db.execute("SELECT version FROM schema_meta").fetchone()[0]
        cols = [r[1] for r in db.execute("PRAGMA table_info(events)").fetchall()]
    assert ver == SCHEMA_VERSION
    assert "event_id" in cols


@contextmanager
def closing_conn(path: Path):
    conn = sqlite3.connect(path)
    try:
        yield conn
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Independent review blockers (INDEPENDENT_REVIEW.md): STAB-DELTA-01/02/03, STAB-SDK-04, STAB-EXEC-05
# ---------------------------------------------------------------------------


def _legacy_db_with_null_event(path: Path) -> None:
    with closing_conn(path) as db:
        db.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, record TEXT NOT NULL)")
        db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, task_id TEXT, session_id TEXT, event_type TEXT, payload TEXT, created_at REAL)")
        db.execute("INSERT INTO events VALUES (1, 't1', 's1', NULL, '{}', 1.0)")  # violates new kind NOT NULL
        db.commit()


def test_stab_delta_01_failed_migration_rolls_back_and_is_not_accepted_on_retry(tmp_path: Path):
    db_file = tmp_path / "legacy_fail.sqlite3"
    _legacy_db_with_null_event(db_file)

    for _ in range(2):  # the retry must fail the same way, never "succeed" over an empty new table
        with pytest.raises(sqlite3.Error):
            _backup_and_migrate_db(db_file)

    with closing_conn(db_file) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        cols = [r[1] for r in db.execute("PRAGMA table_info(events)").fetchall()]
        rows = db.execute("SELECT count(*) FROM events").fetchone()[0]
        v3 = (
            db.execute("SELECT count(*) FROM schema_meta WHERE version=?", (SCHEMA_VERSION,)).fetchone()[0]
            if "schema_meta" in tables
            else 0
        )
    assert "events_v2_backup" not in tables
    assert "event_id" not in cols, "original legacy events table must be untouched after rollback"
    assert rows == 1
    assert v3 == 0, "a failed migration must never record the new schema version"


class _CountingClient:
    def __init__(self):
        self.started = 0
        self.closed = 0

    def start(self):
        self.started += 1

    def close(self):
        self.closed += 1
        return {"cleanup_state": "verified", "complete_tree": True}


def test_stab_delta_02_turn_exception_closes_client_and_shutdown_reports_truthfully(tmp_path: Path):
    client = _CountingClient()
    pool = AcpSessionPool(tmp_path / "p", client_factory=lambda k: client)
    key = _make_key(tmp_path)
    with pytest.raises(ValueError):
        with pool.acquire(key):
            raise ValueError("turn failed")
    assert client.closed == 1
    assert pool.shutdown()["cleanup_state"] == "verified"
    assert client.closed == 1  # no double close


def test_stab_delta_02_failed_close_is_tracked_and_reported_unknown(tmp_path: Path):
    class StuckClient(_CountingClient):
        def close(self):
            self.closed += 1
            raise OSError("cannot stop process tree")

    client = StuckClient()
    pool = AcpSessionPool(tmp_path / "p2", client_factory=lambda k: client)
    key = _make_key(tmp_path)
    with pytest.raises(ValueError):
        with pool.acquire(key):
            raise ValueError("boom")
    result = pool.shutdown()
    assert result["cleanup_state"] == "unknown"
    assert result["unclosed_sessions_count"] == 1


def test_stab_delta_03_shutdown_during_start_never_yields_and_closes_client(tmp_path: Path):
    entered = threading.Event()
    release = threading.Event()

    class SlowStart(_CountingClient):
        def start(self):
            entered.set()
            release.wait(5)
            super().start()

    client = SlowStart()
    pool = AcpSessionPool(tmp_path / "p3", client_factory=lambda k: client)
    key = _make_key(tmp_path)
    outcome: dict = {}

    def worker():
        try:
            with pool.acquire(key):
                outcome["yielded"] = True
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = str(exc)

    t = threading.Thread(target=worker)
    t.start()
    assert entered.wait(5)
    pool.shutdown()
    release.set()
    t.join(5)
    assert not t.is_alive()
    assert "yielded" not in outcome
    assert "shut down" in outcome.get("error", "")
    assert client.closed == 1




def _make_long_fixture(path: Path) -> None:
    """Only skip if the OS itself rejects the test directory before the CLI runs."""
    try:
        path.mkdir(parents=True)
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        # WinError 3 also means "missing path". Never swallow it for a short path
        # or when even the parent directory is missing.
        units = len(str(path.absolute()).encode("utf-16-le", "surrogatepass")) // 2
        if code in (3, 206) and units >= 248 and path.parent.is_dir():
            pytest.skip(f"LONG_PATH_FIXTURE_UNAVAILABLE (WinError {code}). Recheck with LongPathsEnabled=1")
        raise


@pytest.mark.parametrize("code", [3, 206])
def test_long_fixture_windows_limits(tmp_path, monkeypatch, code):
    exc = FileNotFoundError("fixture rejected")
    exc.winerror = code
    def fail(*args, **kwargs):
        raise exc

    with monkeypatch.context() as mp:
        mp.setattr(Path, "mkdir", fail)
        with pytest.raises(pytest.skip.Exception, match="LONG_PATH_FIXTURE_UNAVAILABLE"):
            _make_long_fixture(tmp_path / ("W" * 248))
        with pytest.raises(FileNotFoundError):
            _make_long_fixture(tmp_path / "short")
        with pytest.raises(FileNotFoundError):
            _make_long_fixture(tmp_path / "missing" / ("W" * 248))
        exc.winerror = 5
        with pytest.raises(FileNotFoundError):
            _make_long_fixture(tmp_path / ("W" * 248))


@pytest.mark.windows_only
def test_stab_exec_05_long_state_path_runs_via_public_cli(tmp_path: Path):
    # Long attempt/state paths (> MAX_PATH) must work; only the process *cwd* (workspace) is limited.
    ws = tmp_path / "ws"
    ws.mkdir()
    st = tmp_path / ("L" * 90) / ("M" * 90) / ("state_" + "S" * 60)
    _make_long_fixture(st)
    assert cli_main(["--workspace", str(ws), "--state-dir", str(st), "init"]) == 0
    proc = subprocess.run(
        [sys.executable, "-m", "agent_mesh.cli", "--workspace", str(ws), "--state-dir", str(st),
         "exec", "--deadline", "30", "--", sys.executable, "-c", "print(42)"],
        cwd=Path(__file__).resolve().parents[2], capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "42"


@pytest.mark.windows_only
def test_stab_exec_05_overlong_workspace_is_rejected_with_clear_reason(tmp_path: Path):
    ws = tmp_path / ("W" * 120) / ("V" * 120)
    _make_long_fixture(ws)
    st = tmp_path / "state"
    assert cli_main(["--workspace", str(ws), "--state-dir", str(st), "init"]) == 0
    proc = subprocess.run(
        [sys.executable, "-m", "agent_mesh.cli", "--workspace", str(ws), "--state-dir", str(st),
         "exec", "--deadline", "30", "--", sys.executable, "-c", "print(42)"],
        cwd=Path(__file__).resolve().parents[2], capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode != 0
    assert "CreateProcess limit" in proc.stderr


# ---------------------------------------------------------------------------
# Revision 2 blockers: STAB-POOL-OWNERSHIP-06 (3 edges), ACP _call_acp update,
# and guardian pre-meta fault injection ownership proof.
# ---------------------------------------------------------------------------


def test_stab_pool_ownership_06_partial_start_failure_closes_client(tmp_path: Path):
    class PartialStart(_CountingClient):
        def start(self):
            super().start()
            raise OSError("injected failure after owned resource acquisition")

    client = PartialStart()
    pool = AcpSessionPool(tmp_path / "own_partial", client_factory=lambda _: client)
    key = _make_key(tmp_path)
    with pytest.raises(OSError, match="injected failure"):
        with pool.acquire(key):
            pass

    assert client.started == 1
    assert client.closed == 1
    assert pool.get_slot(key) is None
    receipt = pool.shutdown()
    assert receipt["cleanup_state"] == "verified"
    assert receipt["unclosed_sessions_count"] == 0


def test_stab_pool_ownership_06_inflight_close_prevents_false_verified_shutdown(tmp_path: Path):
    entered = threading.Event()
    release = threading.Event()

    class SlowFailedClose(_CountingClient):
        def close(self):
            self.closed += 1
            entered.set()
            assert release.wait(5)
            raise OSError("injected failure stopping owned client")

    client = SlowFailedClose()
    pool = AcpSessionPool(tmp_path / "own_inflight_close", client_factory=lambda _: client)
    key = _make_key(tmp_path)

    def worker():
        try:
            with pool.acquire(key):
                raise ValueError("turn failed")
        except Exception:  # noqa: BLE001
            pass

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    assert entered.wait(5)

    first_receipt = pool.shutdown()
    assert first_receipt["cleanup_state"] == "unknown"
    assert first_receipt["unclosed_sessions_count"] == 1
    assert len(pool._unclosed) == 1

    release.set()
    t.join(5)
    assert not t.is_alive()

    second_receipt = pool.shutdown()
    assert second_receipt["cleanup_state"] == "unknown"
    assert second_receipt["unclosed_sessions_count"] == 1
    assert client.closed == 2


def test_stab_pool_ownership_06_blocked_start_prevents_false_verified_shutdown(tmp_path: Path):
    entered = threading.Event()
    release = threading.Event()

    class SlowStartFailedClose(_CountingClient):
        def start(self):
            super().start()
            entered.set()
            assert release.wait(5)

        def close(self):
            self.closed += 1
            raise OSError("injected failure closing newly started client")

    client = SlowStartFailedClose()
    pool = AcpSessionPool(tmp_path / "own_blocked_start", client_factory=lambda _: client)
    key = _make_key(tmp_path)
    outcome: dict = {}

    def start_worker():
        try:
            with pool.acquire(key):
                outcome["yielded"] = True
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = f"{type(exc).__name__}: {exc}"

    t = threading.Thread(target=start_worker, daemon=True)
    t.start()
    assert entered.wait(5)

    first_receipt = pool.shutdown()
    assert first_receipt["cleanup_state"] == "unknown"
    assert first_receipt["unclosed_sessions_count"] == 1
    assert len(pool._unclosed) == 1

    release.set()
    t.join(5)
    assert not t.is_alive()
    assert "yielded" not in outcome
    assert "shut down" in outcome.get("error", "")
    assert client.closed == 1
    assert len(pool._unclosed) == 1

    second_receipt = pool.shutdown()
    assert second_receipt["cleanup_state"] == "unknown"
    assert second_receipt["unclosed_sessions_count"] == 1


def test_stab_pool_ownership_06_starting_shutdown_owner_closes_and_writes_receipt(tmp_path: Path):
    """Shutdown interrupted during client.start(): the owner settles the record.

    A STARTING record is owned by the acquiring thread. Shutdown must not claim a
    verified teardown while it is unclosed, and the owning thread must close the
    client and record a close receipt once start() returns.
    """
    entered = threading.Event()
    release = threading.Event()

    class SlowStart(_CountingClient):
        def start(self):
            super().start()
            entered.set()
            assert release.wait(5)

    client = SlowStart()
    pool = AcpSessionPool(tmp_path / "own_start_receipt", client_factory=lambda _: client)
    key = _make_key(tmp_path)
    outcome: dict = {}

    def worker():
        try:
            with pool.acquire(key):
                outcome["yielded"] = True
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = f"{type(exc).__name__}: {exc}"

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    assert entered.wait(5)

    first_receipt = pool.shutdown()
    # (б) not closed yet -> no verified claim and no fabricated close receipt.
    assert first_receipt["cleanup_state"] == "unknown"
    assert first_receipt["unclosed_sessions_count"] == 1
    assert client.closed == 0
    assert pool.cleanup_receipts() == []

    release.set()
    t.join(5)
    assert not t.is_alive()
    assert "yielded" not in outcome
    assert "shut down" in outcome.get("error", "")
    # (а) the owning thread closed the client exactly once and recorded the receipt.
    assert client.closed == 1
    receipts = pool.cleanup_receipts()
    assert len(receipts) == 1
    assert receipts[0]["cleanup_state"] == "verified"
    assert receipts[0]["complete_tree"] is True and receipts[0]["stop_confirmed"] is True
    assert receipts[0]["record_id"]

    second_receipt = pool.shutdown()
    assert second_receipt["cleanup_state"] == "verified"
    assert second_receipt["unclosed_sessions_count"] == 0
    assert client.closed == 1


def test_rc_d2_acp_client_call_acp_preserves_session_updates_and_handles_callbacks(tmp_path: Path):
    from agent_mesh.acp_client import AcpClient
    from agent_mesh.agent_profiles import AgentProfile

    profile = AgentProfile(
        id="dummy",
        transport="acp_stdio",
        executable=sys.executable,
        argv=[sys.executable, "-c", "pass"],
    )
    client = AcpClient(profile=profile, run_dir=tmp_path / "acp_run", workspace=tmp_path)

    submitted: list[dict] = []
    frames_batches = [
        # During session/new (req_id=1), an interleaved callback and an early session/update arrive
        [
            {"seq": 0, "frame": {"jsonrpc": "2.0", "id": "cb1", "method": "fs/read_text_file", "params": {"path": "hello.txt"}}},
            {"seq": 1, "frame": {"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "s_123", "step": "early"}}},
            {"seq": 2, "frame": {"jsonrpc": "2.0", "id": 1, "result": {"sessionId": "s_123"}}},
        ],
        # During prompt (req_id=2), a second update and final response arrive
        [
            {"seq": 3, "frame": {"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "s_123", "step": "turn"}}},
            {"seq": 4, "frame": {"jsonrpc": "2.0", "id": 2, "result": {"stopReason": "end_turn"}}},
        ],
    ]
    batch_idx = 0

    class FakeGuardianClient:
        def submit_frame(self, op_id, turn_id, frame):
            submitted.append(frame)
            return {"status": "ok"}

        def read_frames(self, stream, from_seq=0, max_frames=50):
            nonlocal batch_idx
            if batch_idx < len(frames_batches):
                b = [f for f in frames_batches[batch_idx] if f["seq"] >= from_seq]
                batch_idx += 1
                return {"status": "ok", "frames": b}
            return {"status": "ok", "frames": []}

        def inspect(self):
            return {"pid": 111, "create_time": 222, "alive": True}

    (tmp_path / "hello.txt").write_text("world", encoding="utf-8")
    client.guardian_client = FakeGuardianClient()  # type: ignore[assignment]
    # Inject the handshake state explicitly: the client must only trust _initialized,
    # never a populated server_info (side effect of initialize).
    client.server_info = {"name": "fake"}
    client._initialized = True

    sess_id = client.new_session()
    assert sess_id == "s_123"
    # Verify callback during _call_acp was answered
    assert any(f.get("id") == "cb1" for f in submitted)

    seen_updates: list[dict] = []
    receipt = client.prompt("hi", on_update=seen_updates.append)
    assert receipt["stop_reason"] == "end_turn"
    assert [u.get("step") for u in seen_updates] == ["early", "turn"]


@pytest.mark.windows_only
def test_direct_spawn_pre_meta_fault_injection_records_guardian_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from agent_mesh.execution import ExecutionManager
    import agent_mesh.qwen_detach_spawn as qds

    ws = tmp_path / "ws"
    ws.mkdir()
    st = tmp_path / "st"
    mgr = ExecutionManager(st, workspace=ws, provider="direct")

    # Fault-inject guardian command to exit immediately before guardian.py writes meta.json
    def fake_launch(root: Path, cfg: dict):
        return subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.exit(77)"],
            cwd=str(ws),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    monkeypatch.setattr(qds, "_launch_guardian_or_waiter", fake_launch)
    started_identities: list[tuple[int, int]] = []
    res = mgr.execute(
        [sys.executable, "-c", "print(1)"],
        cwd=ws,
        deadline_s=5.0,
        on_started=lambda pid, ct: started_identities.append((pid, ct)),
    )
    assert len(started_identities) == 1
    assert started_identities[0][0] > 0
    assert res.execution["guardian_exited"] is True
    assert res.execution["cleanup_state"] == "verified"


@pytest.mark.windows_only
def test_stab_meta_race_07_parent_bootstrap_never_clobbers_guardian_meta(tmp_path: Path):
    from agent_mesh.execution import ExecutionManager
    from agent_mesh.guardian import read_json

    ws = tmp_path / "ws_race"
    ws.mkdir()
    st = tmp_path / "st_race"
    mgr = ExecutionManager(st, workspace=ws, provider="direct")

    res = mgr.execute(
        [sys.executable, "-c", "import time; time.sleep(0.1); print('ok')"],
        cwd=ws,
        deadline_s=10.0,
    )
    assert res.exit_code == 0
    run_dir = Path(res.execution["run_dir"])
    meta = read_json(run_dir / "meta.json")
    assert meta is not None
    # Guardian's fields must be preserved and never overwritten by parent's spawned phase
    assert meta.get("phase") == "running"
    assert meta.get("child_pid") is not None and meta["child_pid"] > 0
    assert meta.get("execution_budget_s") == 10.0
    bootstrap = read_json(run_dir / "bootstrap.json")
    assert bootstrap is not None
    assert bootstrap.get("phase") == "spawned"


def test_stab_pool_ownership_06_reservation_before_factory_trace(tmp_path: Path):
    entered = threading.Event()
    release = threading.Event()

    class TraceClient(_CountingClient):
        def __init__(self):
            super().__init__()
            self.trace: list[str] = []

        def start(self):
            self.trace.append("start")
            super().start()

        def close(self):
            self.trace.append("close")
            return super().close()

    client = TraceClient()

    def slow_factory(_):
        entered.set()
        assert release.wait(5)
        return client

    pool = AcpSessionPool(tmp_path / "res_trace", client_factory=slow_factory)
    key = _make_key(tmp_path)
    outcome: dict = {}

    def worker():
        try:
            with pool.acquire(key):
                outcome["yielded"] = True
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = str(exc)

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    assert entered.wait(5)

    receipt = pool.shutdown()
    assert receipt["cleanup_state"] == "unknown"
    assert receipt["unclosed_sessions_count"] == 1
    assert client.started == 0
    assert client.closed == 0

    release.set()
    t.join(5)
    assert not t.is_alive()
    assert "shut down" in outcome.get("error", "")
    assert client.started == 0
    assert client.closed == 1
    assert client.trace == ["close"]


