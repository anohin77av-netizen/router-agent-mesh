import json
import sqlite3
import sys
from contextlib import closing
from types import SimpleNamespace

import pytest

from agent_mesh import context_levels as levels, forum_operator as forum, token_budget as tb
from agent_mesh.forum_context import build_turn_context


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setitem(sys.modules, "tiktoken", None)
    forum._reset_encoder_cache()
    yield
    forum._reset_encoder_cache()


def test_shared_offline_budget():
    assert forum.tokens is levels.estimate_tokens is tb.estimate_tokens
    assert [forum.tokens(s) for s in ("", "abcd", "яя", "🙂")] == [0, 2, 2, 2]
    pack = levels.build_context_pack("я" * 9999, level="L0")
    assert 0 < pack.estimated_tokens <= levels.L0_MAX_TOKENS
    assert pack.estimated_tokens == forum.tokens(pack.system_instructions + "\n\n" + pack.task_prompt)


def test_model_and_missing_encoding(monkeypatch):
    fake = SimpleNamespace(encoding_for_model={"known": SimpleNamespace(encode_ordinary=lambda _: [1])}.__getitem__)
    monkeypatch.setitem(sys.modules, "tiktoken", fake)
    assert tb.estimate_tokens("abcd", "known") == 1
    assert tb.estimate_tokens("abcd", "unknown") == 2


def test_paged_blind_history():
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE forum_topics(project,topic,title,state,budget,decision);
            INSERT INTO forum_topics VALUES('p','t','title','blind',1,NULL);
            CREATE TABLE forum_posts(project,topic,seq,kind,author,text);
        """)
        db.executemany("INSERT INTO forum_posts VALUES('p','t',?,'open','a','я')", [(i,) for i in range(100)])
        db.execute("INSERT INTO forum_posts VALUES('p','t',100,'proposal','a','private')")
        event = dict(seq=101, parent=98, kind="question", text="q")
        c = build_turn_context(db, "p", "t", event, context_tokens=900)
        seq = [post["seq"] for post in c["recent_posts"]]
        assert 16 < len(seq) < 99 and seq == sorted(seq) and seq[-2:] == [97, 99]
        assert c["omitted_posts"] == 99 - len(seq)
        assert forum.tokens(json.dumps(c, ensure_ascii=False)) <= 900
