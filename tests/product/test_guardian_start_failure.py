"""Startup failure still leaves every parent pipe owned for close/retry."""
import os
import sys
import pytest
import agent_mesh.guardian_control as control


@pytest.mark.windows_only
def test_failed_spawn_releases_parent_and_child_pipe_ends(tmp_path, monkeypatch):
    descriptors = []
    real_pipe = os.pipe
    def tracked_pipe():
        pair = real_pipe()
        descriptors.extend(pair)
        return pair
    class EmptyJob:
        def __init__(self, name):
            pass
        def spawn(self, *args, **kwargs):
            raise OSError('injected spawn failure')
        def terminate(self, code):
            pass
        def active_count(self):
            return 0
        def close(self):
            pass
    monkeypatch.setattr(control.os, 'pipe', tracked_pipe)
    monkeypatch.setattr(control, 'WindowsJob', EmptyJob)
    server = control.GuardianControlServer('spawn-failure', tmp_path / 'run', [sys.executable])
    try:
        with pytest.raises(OSError, match='injected spawn failure'):
            server.start()
        receipt = server.close()
        leaked = []
        for fd in descriptors:
            try:
                os.fstat(fd)
            except OSError:
                continue
            leaked.append(fd)
        assert leaked == []
        assert receipt['resources_closed'] is True
    finally:
        for fd in descriptors:
            try:
                os.close(fd)
            except OSError:
                pass
