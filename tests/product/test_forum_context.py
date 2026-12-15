import json
import pytest
from agent_mesh.forum_context import build_turn_context
from agent_mesh.forum_operator import Operator, tokens


def make(tmp_path):
    return Operator(tmp_path, tmp_path, "demo", {"codex": ["api"]}, object())


@pytest.mark.needs_tiktoken_encoding
def test_context_digest_respects_token_budget_priority_and_omitted_count(tmp_path):
    op = make(tmp_path)
    op.open("one", "Review", 5000, ["api"], budget=30)

    def write(kind, key, **kw):
        return op.write(kind, topic="one", text=key, key=key, **kw)["seq"]

    d = write("decision", "approve", parent=write("proposal", "plan"))
    write("assign", "work", parent=d, task="job", resource="src/sk-syntheticexample.py", assignee="codex")
    write("objection", "risk")
    for i in range(20):
        last = op.write("question", topic="one", text="long " * 300, key="long-" + str(i))["seq"]
    with op.db() as db:
        c = build_turn_context(
            db, "demo", "one", dict(seq=last + 1, kind="question", text="review"), context_tokens=600
        )
    assert tokens(json.dumps(c, ensure_ascii=False)) <= 600 and c["decision"]["seq"] == d
    assert (
        "syntheticexample" not in c["active_tasks"][0]["resource"]
        and c["open_objections"][0]["text"] == "risk"
    )
    seq = [p["seq"] for p in c["recent_posts"]]
    assert seq == sorted(seq) and seq[-1] == last and c["omitted_posts"] == 25 - len(seq) > 0


@pytest.mark.needs_tiktoken_encoding
def test_context_digest_isolates_blind_posts_and_redacts_secrets(tmp_path):
    op = make(tmp_path)
    op.open("one", "Review", 5000, ["api"], blind=True)
    op.write("proposal", topic="one", text="private", key="private")
    with op.db() as db:
        c = build_turn_context(
            db, "demo", "one", dict(seq=9, kind="question", text="Bearer " + "x" * 30 + " sk-" + "z" * 40)
        )
    assert [r["kind"] for r in c["recent_posts"]] == ["open"]
    assert "private" not in str(c) and "xxx" not in str(c) and "zzz" not in str(c)


def test_context_digest_rejects_out_of_range_params():
    for params in [dict(context_tokens=255), dict(context_tokens=8193), dict(max_post_chars=63)]:
        with pytest.raises(ValueError):
            build_turn_context(None, None, None, None, **params)
