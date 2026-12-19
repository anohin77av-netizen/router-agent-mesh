import json
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from agent_mesh import observer_runtime


@pytest.mark.parametrize("final", [False, True])
def test_slow_initial_publication_cannot_overwrite_newer_snapshot(tmp_path, monkeypatch, final):
    pool = Mock()
    pool.observer_snapshot.side_effect = [{"slot_count": 0}, {"slot_count": 1}]
    publisher = observer_runtime.PoolObservationPublisher(pool, tmp_path, instance_id="test")
    entered, release = threading.Event(), threading.Event()
    real_temp = observer_runtime.tempfile.NamedTemporaryFile

    def slow_temp(**kwargs):
        if not entered.is_set():
            entered.set()
            assert release.wait(5)
        return real_temp(**kwargs)

    monkeypatch.setattr(observer_runtime.tempfile, "NamedTemporaryFile", slow_temp)
    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(publisher.publish_once)
        try:
            assert entered.wait(5)
            if final:
                publisher.stop()
            else:
                publisher.publish_once()
        finally:
            release.set()
        first.result(timeout=5)
    payload = json.loads(publisher.target_file.read_text(encoding="utf-8"))
    assert payload["publication_sequence"] == 2
    assert payload["slot_count"] == 1
    assert payload["is_final"] == final
