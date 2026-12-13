"""A closed guardian owns one generation and cannot reuse stale stop proof."""
import sys
import pytest
from agent_mesh.guardian_control import GuardianControlServer


@pytest.mark.windows_only
def test_guardian_rejects_restart_after_positive_close(tmp_path):
    server = GuardianControlServer('closed-generation', tmp_path / 'run',
        [sys.executable, '-c', 'import time; time.sleep(30)'], cancel_grace_s=2)
    try:
        server.start()
        first_pid = server.child_pid
        receipt = server.close()
        assert receipt['cleanup_state'] == 'verified'
        assert receipt['complete_tree'] is True
        with pytest.raises(RuntimeError, match='closed|closing|restart'):
            server.start()
        assert server.child_pid == first_pid
        assert server.job is None
        assert server.close() == receipt
    finally:
        server._close_receipt = None
        server.close()
