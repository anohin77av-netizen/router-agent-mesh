import json

from agent_mesh import failure_index


def test_overlong_id_uses_artifact():
    ref = failure_index.remember("job", [{"test_id": "я" * 5000}])
    assert ref == {"total": 1, "fetch": "artifact"}


def test_complete_page_size():
    ids = ["片" * 120 + str(i) for i in range(129)]
    ref = failure_index.remember("job", [{"test_id": x} for x in ids])
    task = {"tool_result": {"failure_index": ref}}
    offset, actual = 0, []
    while offset is not None:
        page = failure_index.page("job", task, offset)
        assert len(json.dumps(page, ensure_ascii=False).encode()) <= 4096
        assert page["test_ids"]
        actual.extend(page["test_ids"])
        offset = page["next_offset"]
    assert ids == actual
