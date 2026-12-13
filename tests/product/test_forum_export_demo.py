import json
import threading
import subprocess
import sys
from urllib.request import Request, urlopen
import pytest
from agent_mesh.forum_operator import Operator
from agent_mesh.forum_web import server
from agent_mesh.forum_export import assert_sanitized_export, export_topic_bundle


def request_for(op, action=None, path="/api", **args):
    srv, key = server(op, dispatch_state={"active": False, "error": "paused"})
    thread = threading.Thread(target=srv.serve_forever, args=(0.01,))
    thread.start()
    try:
        origin = "http://" + srv.address
        req = Request(
            origin + path,
            data=json.dumps(dict(action=action, **args)).encode() if action else None,
            headers={"Authorization": "Bearer " + key, "Origin": origin, "Content-Type": "application/json"},
        )
        with urlopen(req, timeout=4) as r:
            assert r.status == 200
            return json.load(r) if action else (r.read().decode(), r.headers["Content-Security-Policy"])
    finally:
        srv.shutdown()
        thread.join()
        srv.server_close()


@pytest.fixture
def sample(tmp_path):
    cfg = dict(
        path=str(tmp_path / "data"), workspace=str(tmp_path), project="sample", profiles={"codex": ["api"]}
    )
    (tmp_path / "cfg.json").write_text(json.dumps(cfg))
    op = Operator(**cfg)
    op.open("one", "test", 5000, ["api"])
    with op.db() as db:
        db.execute(
            "INSERT INTO forum_runs(project,topic,agent,seq,state,reserve,actual,session) VALUES('sample','one','codex',1,'posted',500,230,'test-session')"
        )
    return op


def test_export_topic_bundle_matches_db_counts_and_12char_fingerprint(sample):
    b = export_topic_bundle(sample, "one")
    assert b["verified"]["used"] == 230 and len(b["verified"]["checks"][0]["session_fingerprint"]) == 12
    assert len(b["transcript"]["posts"]) == len(b["verified"]["receipts"]) == 1 and b["summary_md"]
    assert "test-session" not in str(b)


def test_export_sanitizer_rejects_local_paths_and_tokens_but_allows_seq_refs(sample):
    assert_sanitized_export(["#20", "# Title"])
    for s in [
        "C:/Users/x",
        "D:/work/report",
        r"\\server\share\x",
        "/home/u/x",
        "Bearer " + "a" * 15,
        "http://127.0.0.1:8000/#" + "a" * 16,
    ]:
        with pytest.raises(ValueError):
            assert_sanitized_export(dict(value=[s]))
    sample.write("question", topic="one", text="/home/u/x", key="unsafe")
    with pytest.raises(ValueError):
        export_topic_bundle(sample, "one")


def test_web_api_export_and_operator_cli_export_write_three_files(sample, tmp_path):
    assert request_for(sample, "export", topic="one")["verified"]["used"] == 230
    dest = tmp_path / "bundle"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_mesh.forum_operator",
            str(tmp_path / "cfg.json"),
            "--export",
            "one",
            "--output",
            str(dest),
        ],
        check=True,
    )
    assert sorted(p.name for p in dest.iterdir()) == ["summary.md", "transcript.json", "verified.json"]
