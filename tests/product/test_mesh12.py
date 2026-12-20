"""Audit regressions. Temporary state and synthetic markers only."""
import hashlib
import json
import random
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from agent_mesh import forum, forum_evidence, launch_policy, maintenance, worker_access
from agent_mesh.allowed_roots import load_allowed_roots_file
from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.gateway.jsonrpc_router import JsonRpcRouterMixin, QwenTransportError
from agent_mesh.gui.git_trust import _git_config_has_unsafe_section
from agent_mesh.liveness import observe
from agent_mesh.mesh_schema import SchemaError, ensure_schema
from test_adaptive_execution import add, build
from test_independent_check import protected


def test_checker_no_parent_credentials(tmp_path, monkeypatch):
    d, path = protected(tmp_path, "import os\nassert 'EXAMPLE_OPERATOR_MARKER' not in os.environ")
    d.tick()
    monkeypatch.setenv("EXAMPLE_OPERATOR_MARKER", "synthetic-only")
    assert forum_evidence.check_result(d, "sample", path)["passed"]


def test_checker_timeout_stops_descendant(tmp_path, monkeypatch):
    marker = tmp_path / "late"
    child = f"import time, pathlib; time.sleep(1.7); pathlib.Path({str(marker)!r}).touch()"
    d, path = protected(tmp_path, f"""import subprocess, sys, time, pathlib
subprocess.Popen([sys.executable, "-I", "-S", "-c", {child!r}])
pathlib.Path({str(tmp_path / 'started')!r}).touch()
time.sleep(20)
""")
    monkeypatch.setattr(forum_evidence, "_CHECK_TIMEOUT_S", 1.0)
    d.tick()
    result = forum_evidence.check_result(d, "sample", path)
    assert (tmp_path / "started").exists()
    assert result["exit_code"] == 124 and not result["passed"]
    time.sleep(1.9)
    assert not marker.exists()


def test_over_capacity_is_zero_and_manual(tmp_path):
    d = build(tmp_path, slots=2)
    with d.op.db() as db:
        for i, agent in enumerate(("codex", "grok", "agy")):
            db.execute("""INSERT INTO forum_runs(project,topic,agent,seq,state,reserve,created,detail,error)
                VALUES('mesh','work',?,?,'uncertain',0,0,?,'missing_gateway_record')""",
                       (agent, i + 100, "forum-" + str(i).zfill(32)))
        assert d.op.routing.snapshot(db, "mesh")["slots"] == 0
    d.expire_stale()
    report = d.diagnostics()
    assert report["blocked_slots"] == report["missing_gateway_record"] == 3
    assert report["free"] == 0 and report["over_limit"] == 1
    assert "--recover" in report["action"]
    assert {r["liveness"] for r in report["project_runs"]} == {"unconfirmed"}


def test_dependency_notice_once_across_restart_and_concurrency(tmp_path):
    d = build(tmp_path)
    add(d)
    add(d, "child", depends_on=["sample"])
    with d.op.db() as db:
        db.execute("UPDATE forum_posts SET created=0 WHERE kind='assign'")
        db.execute("UPDATE forum_routes SET rejects=2 WHERE task='sample'")
    assert d.diagnostics()["topic_dependencies"][0]["reason"] == "escalated"
    with ThreadPoolExecutor(2) as pool:
        events = list(pool.map(lambda _: Dispatcher(d.op, "work").tick(), range(2)))
    assert sorted(e["state"] for e in events) == ["escalate", "wait"]
    assert next(e for e in events if e["state"] == "escalate")["upstream"] == "sample"
    assert Dispatcher(d.op, "work").tick() == {"state": "wait"}
    assert not d.op.transport.calls


def test_old_writer_cannot_verify_unchecked(tmp_path):
    d, _ = protected(tmp_path, "raise SystemExit(0)")
    d.tick()
    with closing(sqlite3.connect(d.op.board.db_path)) as db:
        with pytest.raises(sqlite3.IntegrityError, match="independent_check_required"):
            db.execute("UPDATE forum_tasks SET state='verify' WHERE task='sample'")


@pytest.mark.parametrize("sql", ["DROP TABLE forum_checks", "DROP TRIGGER mesh_verify_guard",
                                 "UPDATE mesh_schema_versions SET version=99"])
def test_corrupt_schema_never_bootstraps_empty(tmp_path, sql):
    d = build(tmp_path)
    with d.op.db() as db:
        db.execute(sql)
    with pytest.raises(SchemaError):
        d.op.read()


def test_old_schema_and_transaction_rollback():
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript(forum.SCHEMA)
        db.execute("INSERT INTO forum_checks(project,topic,task,checker) VALUES('p','q','t','c')")
        db.commit()
        ensure_schema(db, "forum_checks", forum.SCHEMA)
        assert db.execute("SELECT checker FROM forum_checks").fetchone()[0] == "c"
        with pytest.raises(SchemaError):
            ensure_schema(db, "stage_kit_digests", "CREATE TABLE stage_kit_digests(x TEXT);")
        assert not db.execute("PRAGMA table_info(stage_kit_digests)").fetchall()


def test_backup_wal_rollback_and_tamper(tmp_path):
    src = tmp_path / "state"
    src.mkdir()
    out, restored = tmp_path / "backup", tmp_path / "restored"
    with closing(sqlite3.connect(src / "tasks.sqlite3")) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE model(id)")
        db.execute("INSERT INTO model VALUES(42)")
        db.commit()
        digests = maintenance.snapshot(src, out)
    assert digests == maintenance.verify(out) == maintenance.snapshot(out, restored, restore=True)
    with closing(sqlite3.connect(restored / "tasks.sqlite3")) as db:
        assert db.execute("SELECT id FROM model").fetchone()[0] == 42
    with pytest.raises(ValueError):
        maintenance.snapshot(out, src, restore=True)
    (out / "manifest.json").write_text('{"version":1,"files":{"../bad.db":"xxx"}}')
    with pytest.raises(ValueError):
        maintenance.snapshot(out, tmp_path / "new", restore=True)
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("before,after", [(b"[]", b"[] "), (None, b"[]"), (b"[]", None)])
def test_pinned_roots(tmp_path, monkeypatch, before, after):
    path = tmp_path / "roots.json"
    monkeypatch.setattr(launch_policy, "_pin", None)
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(path))
    if before is not None:
        path.write_bytes(before)
    launch_policy.pin_roots()
    launch_policy.check_launch()
    if after is None:
        path.unlink()
    else:
        path.write_bytes(after)
    with pytest.raises(PermissionError):
        launch_policy.check_launch()
    with pytest.raises(PermissionError):
        load_allowed_roots_file()


def test_operator_pin_and_strict_launch(tmp_path, monkeypatch):
    monkeypatch.setattr(launch_policy, "_pin", None)
    path = tmp_path / "roots"
    path.write_bytes(b"[]")
    monkeypatch.setenv("ROUTER_ALLOWED_ROOTS_FILE", str(path))
    monkeypatch.setenv("MESH_ALLOWED_ROOTS_SHA256", hashlib.sha256(b"changed").hexdigest())
    with pytest.raises(PermissionError):
        launch_policy.pin_roots()
    monkeypatch.delenv("MESH_ALLOWED_ROOTS_SHA256")
    monkeypatch.setenv("MESH_REQUIRE_ISOLATION", "1")
    with pytest.raises(PermissionError):
        launch_policy.check_launch()
    with pytest.raises(PermissionError):
        launch_policy.isolate(["a"], "qwen")
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(PermissionError):
        launch_policy.isolate(["a"], "direct")


def test_access_denies_writable_identity(tmp_path):
    report = worker_access.inspect(tmp_path, tmp_path, tmp_path / "missing")
    assert report["state"] == "writable"
    assert "workspace_parent" in report


@pytest.mark.skipif(sys.platform != "win32", reason="Windows device namespace paths")
def test_windows_device_namespace_paths_rejected(tmp_path, monkeypatch):
    from pathlib import Path

    from agent_mesh.allowed_roots import is_forbidden_system_root, is_sensitive_root

    monkeypatch.setattr(launch_policy, "_pin", None)
    ssh_ext = Path("\\\\?\\" + str(Path.home() / ".ssh"))
    tmp_ext = "\\\\?\\" + str(tmp_path)
    assert is_forbidden_system_root(Path(r"\\?\C:\Windows"))
    assert is_sensitive_root(ssh_ext)
    roots_file = tmp_path / "roots.json"
    roots_file.write_text(json.dumps([str(ssh_ext), tmp_ext]), encoding="utf-8")
    assert load_allowed_roots_file(roots_file) == ()


def test_liveness_boundaries():
    assert observe(2, 10).state == "running"
    assert observe(10, 10).state == "quiet"
    assert observe(11, 10, held=True).state == "suspect"
    assert observe(11, 10).breach == "STOP_STALL_IDLE"
    assert observe(11, 10, first=True).breach == "STOP_STALL_TTFT"
    assert observe(11, 10, gateway=True).breach is None
    assert observe(0, 10, missing=True).state == "unconfirmed"


def test_seeded_rpc_config_fuzz(tmp_path, monkeypatch):
    rng = random.Random(9012)
    path = tmp_path / "roots"
    monkeypatch.setattr(launch_policy, "_pin", None)
    extract = JsonRpcRouterMixin._extract_payload
    for _ in range(128):
        text = "".join(rng.choices('aЯ#[]\n\t;{}"\\/ ', k=rng.randrange(80)))
        bad = rng.choice([None, 1, False, text, [text]])
        with pytest.raises(QwenTransportError):
            extract({"message": {"parts": [bad]}})
        assert JsonRpcRouterMixin.handle_jsonrpc(None, bad)["error"]["code"] == -32600
        path.write_text("[" + json.dumps(text) + ",", encoding="utf-8")
        assert load_allowed_roots_file(path) == ()
        assert isinstance(_git_config_has_unsafe_section(text), bool)
        assert _git_config_has_unsafe_section(rng.choice(["", " ", "\t"]) + '[filter "x"]\n' + text)
    with pytest.raises(QwenTransportError):
        extract({"message": {"parts": [{"text": "[" * 5000 + "]" * 5000}]}})


def test_unobservable_stale_run_cannot_be_reissued(tmp_path):
    d = build(tmp_path)
    add(d)
    _, run, _ = d.claim()
    with d.op.db() as db:
        db.execute("UPDATE forum_runs SET created=0")
    d.expire_stale()
    assert d.status()[0]["state"] == "uncertain"
    assert d.diagnostics()["missing_gateway_record"] == 0
    assert not d.claim()
    assert d.abort_run(run)


def test_refuse_shared_startup(tmp_path, monkeypatch):
    monkeypatch.setenv("MESH_REQUIRE_ISOLATION", "1")
    with pytest.raises(PermissionError, match="writable or unknown"):
        launch_policy.check_launch(paths=(tmp_path, tmp_path))


def test_guardian_uncertain_cleanup_never_passes(tmp_path, monkeypatch):
    from agent_mesh.guardian import public_exit_code

    def incomplete(_root):
        return public_exit_code(dict(complete_tree=False, outcome="completed", cleanup_state="unknown", cli_exit=0))

    d, path = protected(tmp_path, "raise SystemExit(0)")
    monkeypatch.setattr(forum_evidence, "run_guardian", incomplete)
    d.tick()
    assert not forum_evidence.check_result(d, "sample", path)["passed"]
    assert d.tick() == {"state": "wait"}
