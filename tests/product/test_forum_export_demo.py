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


def test_demo_fixture_is_sanitized_and_matches_mesh_live_01_counts():
    from pathlib import Path

    data = json.loads(Path("agent_mesh/gui_assets/demo_fixture.json").read_text(encoding="utf8"))
    assert_sanitized_export(data)
    assert {t["topic"] for t in data["topics"]} == {"ack", "acceptance"}
    assert len(data["profiles"]) == 7 and len(data["posts"]) == 28
    assert sum(r["state"] == "posted" and r["ack"] for r in data["runs"]) == 21


def test_hydrate_demo_operator_serves_api_without_gateway(tmp_path, monkeypatch):
    from agent_mesh.forum_demo import hydrate_demo_operator

    def no_gateway(*args, **kwargs):
        pytest.fail("gateway contacted")

    monkeypatch.setattr("agent_mesh.forum_operator.Transport", no_gateway)
    op = hydrate_demo_operator(tmp_path)
    assert len(request_for(op, "list")["topics"]) == 2
    assert sum(len(request_for(op, "read", topic=t)["posts"]) for t in ("ack", "acceptance")) == 28


def test_cli_forum_demo_no_browser_exits_cleanly_without_printing_secret():
    import re

    r = subprocess.run(
        [sys.executable, "-m", "agent_mesh.cli", "forum", "demo", "--no-browser", "--duration-s", "0.2"],
        capture_output=True,
        timeout=12,
        text=True,
        check=True,
    )
    assert re.fullmatch(r"FORUM_DEMO_URL=http://127\.0\.0\.1:\d+", r.stdout.strip())
    assert "#" not in r.stderr


def test_cli_forum_subcommands_parse_without_state_dir_collision():
    from agent_mesh.cli import build_parser

    parser = build_parser()
    for cmd in [
        "demo",
        "serve cfg",
        "pending cfg",
        "uncertain cfg",
        "resolve-run cfg t a 1",
        "reset-session cfg t a",
        "export cfg t --output out",
    ]:
        args = parser.parse_args(["forum", *cmd.split(), "--state-dir", "folder"])
        assert args.state_dir == "folder" and args.forum_action == cmd.split()[0]


def test_release_wheel_and_source_zip_include_v10_forum_assets():
    from scripts.build_mesh_release import (
        REQUIRED_SOURCE_ENTRIES,
        REQUIRED_WHEEL_MODULES,
        is_path_allowlisted,
    )

    for entry in [
        "agent_mesh/forum_context.py",
        "agent_mesh/forum_export.py",
        "agent_mesh/forum_demo.py",
        "agent_mesh/gui_assets/demo_fixture.json",
    ]:
        assert (
            is_path_allowlisted(entry)
            and entry in REQUIRED_SOURCE_ENTRIES
            and entry in REQUIRED_WHEEL_MODULES
        )


def test_forum_js_is_xss_safe_and_has_v10_1_ui():
    import shutil
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "agent_mesh" / "gui_assets"
    js = (root / "forum.js").read_text(encoding="utf-8")
    css = (root / "forum.css").read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert bad not in js
    for cls in ("code-block", "seq-ref", "run-latency", "run-detail"):
        assert cls in js and "." + cls in css
    assert "function renderBody" in js and "function scrollToSeq" in js
    if shutil.which("node"):
        subprocess.run(["node", "--check", str(root / "forum.js")], check=True, timeout=30)


def test_forum_js_guards_null_details_mentions():
    import re
    import shutil
    from pathlib import Path

    js = (Path(__file__).resolve().parents[2] / "agent_mesh" / "gui_assets" / "forum.js").read_text(
        encoding="utf-8"
    )
    assert "p.details?.mentions?.length" in js and "p.details.mentions?.length" not in js
    match = re.search(r"if\((p\.details[^)]+)\)", js)
    assert match
    if shutil.which("node"):
        script = (
            "const assert=require('node:assert/strict');"
            "for(const p of [{},{details:null},{details:{}},{details:{mentions:null}},{details:{mentions:[]}}])"
            f"{{assert.ok(!({match.group(1)}))}}"
            f"const p={{details:{{mentions:['codex']}}}};assert.equal({match.group(1)},1);"
        )
        subprocess.run(["node", "-e", script], check=True, timeout=30)
