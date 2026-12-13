"""Product tests for GuardianControl (interactive session/turn guardian & IPC).

Verifies the 5 core P4.0 invariants:
1. Second turn preserves process PID and 64-bit integer creation_time.
2. Reconnect does not re-launch process or resend prompt (operation_id deduplication).
3. Stale controller epoch is rejected even with valid token.
4. Replay from sequence cursor restores exact frame order without duplicates.
5. Force-cancel tears down Job and quarantines session.
"""

from __future__ import annotations

from pathlib import Path
import sys
import time

import pytest

from agent_mesh.guardian_control import GuardianControlClient, GuardianControlServer


ECHO_CHILD_SCRIPT = """
import sys, json

while True:
    line = sys.stdin.readline()
    if not line:
        break
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
        req_id = msg.get("id")
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"echo": msg.get("method"), "params": msg.get("params")}}) + "\\n")
        sys.stdout.flush()
    except Exception as exc:
        sys.stderr.write(f"error: {exc}\\n")
        sys.stderr.flush()
"""


@pytest.fixture
def echo_script(tmp_path: Path) -> Path:
    script = tmp_path / "echo_child.py"
    script.write_text(ECHO_CHILD_SCRIPT, encoding="utf-8")
    return script


def _wait_for_frames(
    client: GuardianControlClient,
    *,
    stream: str = "stdout",
    from_seq: int = 0,
    min_count: int = 1,
    max_frames: int = 10,
    timeout_s: float = 10.0,
) -> dict:
    deadline = time.monotonic() + timeout_s
    result = client.read_frames(stream, from_seq=from_seq, max_frames=max_frames)
    while len(result.get("frames", [])) < min_count and time.monotonic() < deadline:
        time.sleep(0.02)
        result = client.read_frames(stream, from_seq=from_seq, max_frames=max_frames)
    return result


@pytest.mark.windows_only
def test_invariant_1_second_turn_preserves_pid_and_integer_creation_time(tmp_path: Path, echo_script: Path):
    server = GuardianControlServer(
        session_id="sess_inv1",
        run_dir=tmp_path / "server1",
        argv=[sys.executable, str(echo_script)],
    )
    server.start()
    try:
        client = GuardianControlClient(port=server.ipc_port, token=server.ipc_token)
        client.claim_controller(epoch=1)

        # Turn 1
        res1 = client.submit_frame(
            operation_id="op_1",
            turn_id="turn_1",
            frame={"jsonrpc": "2.0", "id": 1, "method": "test_turn_1"},
        )
        assert res1["status"] == "ok"
        assert res1["deduplicated"] is False

        # Read frames for Turn 1
        frames1 = _wait_for_frames(client, stream="stdout", from_seq=0, min_count=1)
        assert len(frames1["frames"]) >= 1
        assert frames1["frames"][0]["frame"]["id"] == 1

        info1 = client.inspect()
        pid1 = info1["child_pid"]
        ct1 = info1["child_create_time"]
        assert isinstance(pid1, int) and pid1 > 0
        assert isinstance(ct1, int) and ct1 > 0
        assert info1["launch_count"] == 1

        # Turn 2 in same session
        res2 = client.submit_frame(
            operation_id="op_2",
            turn_id="turn_2",
            frame={"jsonrpc": "2.0", "id": 2, "method": "test_turn_2"},
        )
        assert res2["status"] == "ok"
        assert res2["deduplicated"] is False

        frames2 = _wait_for_frames(client, stream="stdout", from_seq=1, min_count=1)
        assert len(frames2["frames"]) >= 1
        assert frames2["frames"][0]["frame"]["id"] == 2

        info2 = client.inspect()
        assert info2["child_pid"] == pid1
        assert info2["child_create_time"] == ct1
        assert isinstance(info2["child_create_time"], int)
        assert info2["launch_count"] == 1
    finally:
        server.close()


@pytest.mark.windows_only
def test_invariant_2_reconnect_deduplicates_operation_without_relaunch(tmp_path: Path, echo_script: Path):
    server = GuardianControlServer(
        session_id="sess_inv2",
        run_dir=tmp_path / "server2",
        argv=[sys.executable, str(echo_script)],
    )
    server.start()
    try:
        client1 = GuardianControlClient(port=server.ipc_port, token=server.ipc_token, epoch=1)
        client1.claim_controller(epoch=1)

        res1 = client1.submit_frame(
            operation_id="op_idem",
            turn_id="turn_1",
            frame={"jsonrpc": "2.0", "id": 100, "method": "idempotent_test"},
        )
        assert res1["status"] == "ok"
        assert res1["deduplicated"] is False
        initial_frames = _wait_for_frames(client1, stream="stdout", from_seq=0, min_count=1)
        assert len(initial_frames["frames"]) == 1

        # Disconnect client1 simulating network/controller blip
        client1.disconnect()

        # Reconnect with client2 using same or incremented epoch
        client2 = GuardianControlClient(port=server.ipc_port, token=server.ipc_token, epoch=2)
        claim = client2.claim_controller(epoch=2)
        assert claim["status"] == "ok"

        # Re-send same operation_id
        res2 = client2.submit_frame(
            operation_id="op_idem",
            turn_id="turn_1",
            frame={"jsonrpc": "2.0", "id": 100, "method": "idempotent_test"},
        )
        assert res2["status"] == "ok"
        assert res2["deduplicated"] is True

        # Total frames in spool must still be exactly 1 response, NOT 2
        frames = client2.read_frames("stdout", from_seq=0)
        assert len(frames["frames"]) == 1

        info = client2.inspect()
        assert info["launch_count"] == 1
    finally:
        server.close()


@pytest.mark.windows_only
def test_invariant_3_stale_controller_epoch_rejected(tmp_path: Path, echo_script: Path):
    server = GuardianControlServer(
        session_id="sess_inv3",
        run_dir=tmp_path / "server3",
        argv=[sys.executable, str(echo_script)],
    )
    server.start()
    try:
        client_new = GuardianControlClient(port=server.ipc_port, token=server.ipc_token, epoch=5)
        claim_res = client_new.claim_controller(epoch=5)
        assert claim_res["status"] == "ok"
        assert claim_res["epoch"] == 5

        # Stale client trying to claim or submit with lower epoch (e.g. 4)
        client_stale = GuardianControlClient(port=server.ipc_port, token=server.ipc_token, epoch=4)
        stale_claim = client_stale.claim_controller(epoch=4)
        assert stale_claim["status"] == "error"
        assert "Stale controller epoch" in stale_claim["error"]

        stale_submit = client_stale.submit_frame(
            operation_id="stale_op",
            turn_id="turn_stale",
            frame={"jsonrpc": "2.0", "id": 999, "method": "stale"},
        )
        assert stale_submit["status"] == "error"
        assert "Stale controller epoch" in stale_submit["error"]
    finally:
        server.close()


@pytest.mark.windows_only
def test_invariant_4_replay_restores_exact_frame_order(tmp_path: Path, echo_script: Path):
    server = GuardianControlServer(
        session_id="sess_inv4",
        run_dir=tmp_path / "server4",
        argv=[sys.executable, str(echo_script)],
    )
    server.start()
    try:
        client = GuardianControlClient(port=server.ipc_port, token=server.ipc_token)
        client.claim_controller(epoch=1)

        for i in range(5):
            client.submit_frame(f"op_{i}", f"turn_{i}", {"jsonrpc": "2.0", "id": i, "method": f"m_{i}"})

        # Replay from 0
        all_frames = _wait_for_frames(client, stream="stdout", from_seq=0, min_count=5, max_frames=10)["frames"]
        assert len(all_frames) == 5
        for i, f in enumerate(all_frames):
            assert f["seq"] == i
            assert f["frame"]["id"] == i
            assert f["sha256"] is not None

        # Replay from 2
        tail_frames = client.read_frames("stdout", from_seq=2, max_frames=10)["frames"]
        assert len(tail_frames) == 3
        assert [f["seq"] for f in tail_frames] == [2, 3, 4]
    finally:
        server.close()


@pytest.mark.windows_only
def test_invariant_5_force_cancel_tears_down_job_and_quarantines(tmp_path: Path, echo_script: Path):
    server = GuardianControlServer(
        session_id="sess_inv5",
        run_dir=tmp_path / "server5",
        argv=[sys.executable, str(echo_script)],
    )
    server.start()
    try:
        client = GuardianControlClient(port=server.ipc_port, token=server.ipc_token)
        client.claim_controller(epoch=1)

        # Force cancel
        cancel_res = client.cancel_turn("turn_1", mode="force", grace_s=2.0)
        assert cancel_res["status"] == "ok"
        assert cancel_res["mode"] == "force"
        assert cancel_res["quarantined"] is True
        assert cancel_res["stop_confirmed"] is True
        assert cancel_res["cleanup_state"] == "verified"

        info = client.inspect()
        assert info["session_state"] == "quarantined"
        assert info["quarantined"] is True
        assert info["active_processes"] == 0

        # Subsequent submit_frame must be rejected
        submit_after = client.submit_frame("op_post", "turn_post", {"test": 1})
        assert submit_after["status"] == "error"
        assert "closed or quarantined" in submit_after["error"]
    finally:
        server.close()
