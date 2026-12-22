"""Cross-repo acceptance smoke. Set AGY_ROUTER_ROOT to enable."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = os.getenv("AGY_ROUTER_ROOT")
pytestmark = pytest.mark.skipif(not ROOT, reason="set AGY_ROUTER_ROOT")
SCRIPT = Path(__file__).resolve().parents[1] / "scripts/agy_accept.py"


@pytest.fixture
def run(tmp_path):
    repo = tmp_path / "target"
    repo.mkdir()

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(repo), *args], text=True
        ).strip()

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "test")

    def commit(**files):
        for name, text in files.items():
            (repo / name).write_text(text, encoding="utf-8")
        git("add", ".")
        git("-c", "commit.gpgsign=false", "commit", "-qm", "test")
        return git("rev-parse", "HEAD")

    base = commit(
        **{
            "x.py": "def f(x): return 7 if x is None else x",
            "d.md": "old",
            "s.sql": "SELECT 1",
            "c.json": "{}",
        }
    )

    def cli(*args, rc=0):
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(tmp_path / "state"), *args],
            capture_output=True,
            text=True,
            timeout=40,
        )
        assert proc.returncode == rc, (proc.stdout, proc.stderr)
        return json.loads(proc.stdout)

    def start(**kw):
        t = dict(
            intent="fix",
            scope=["x.py"],
            risk="low",
            expected_changes=[],
            preserve=[],
            dialect="sqlite",
            required=[],
        )
        t.update(kw)
        path = tmp_path / "task"
        path.write_text(json.dumps(t))
        cli("start", str(repo), base, str(path))

    return start, commit, cli


def test_probe(run, tmp_path):
    start, commit, cli = run
    start(expected_changes=[["x.py", "BODY_CHANGED", "f"]])
    head = commit(**{"x.py": "def f(x): return x or 7"})
    r = cli("check", head, ROOT, rc=2)
    assert "ops.runtime.anomaly_check" in r["required"] and "review" in r["required"]
    assert cli("check", head, ROOT, rc=2)["new"] == 0
    assert "runtime_probe" in json.dumps(cli("report", r["report_id"]))
    proof = tmp_path / "proof"
    data = dict(head=head, report_id=r["report_id"], checks={})
    for i, name in enumerate(r["required"]):
        artifact = tmp_path / str(i)
        receipt = dict(
            head=head,
            report_id=r["report_id"],
            check=name,
            passed=True,
            complete=True,
            isolated=True,
            verified_by="fixture",
            result={"tests": 1},
        )
        original = json.dumps(receipt).encode()
        artifact.write_bytes(original)
        data["checks"][name] = dict(
            passed=True, file=str(artifact), sha256=hashlib.sha256(original).hexdigest()
        )
    proof.write_text(json.dumps(dict(data, head="0" * 40)))
    cli("attest", str(proof), rc=4)
    proof.write_text(
        json.dumps(
            dict(data, checks=dict.fromkeys(data["checks"], data["checks"][name]))
        )
    )
    cli("attest", str(proof), rc=4)
    proof.write_text(json.dumps(data))
    artifact.write_bytes(b"changed")
    cli("attest", str(proof), rc=4)
    artifact.write_bytes(original)
    assert cli("attest", str(proof))["action"] == "ACCEPT"
    cli("attest", str(proof), rc=4)
    later = commit(**{"x.py": "def f(x): return x or 8"})
    assert cli("check", later, ROOT, rc=2)["tier"] != "FAST"


def test_repair_loop(run):
    start, commit, cli = run
    start()
    first = commit(**{"x.py": "def f(:"})
    r = cli("check", first, ROOT, rc=3)
    assert cli("check", first, ROOT, rc=3)["report_id"] == r["report_id"]
    second = commit(**{"x.py": "def f(x:"})
    cli("check", second, ROOT, rc=4)
    third = commit(**{"x.py": "def f(x): return x"})
    assert "review" in cli("check", third, ROOT, rc=2)["required"]


def test_scope(run):
    start, commit, cli = run
    start()
    cli("check", "HEAD", ROOT, rc=4)
    cli("check", commit(**{"d.md": "other"}), ROOT, rc=3)


def test_added(run):
    start, commit, cli = run
    start(scope=["new.py"])
    cli("check", commit(**{"new.py": "pass"}), ROOT, rc=4)


def test_docs(run):
    start, commit, cli = run
    start(scope=["d.md"], intent="docs")
    assert cli("check", commit(**{"d.md": "updated"}), ROOT)["action"] == "ACCEPT"


def test_sql_config_agent(run):
    start, commit, cli = run
    start(scope=["s.sql", "c.json"], intent="agent")
    r = cli("check", commit(**{"s.sql": "select 2", "c.json": '{"x":1}'}), ROOT, rc=2)
    assert set(r["required"]) == {"tests", "review", "mesh.cli.anomaly_check"}
    assert set(cli("report", r["report_id"])["raw"]) == {"s.sql", "c.json"}


def test_missing_router(run):
    start, commit, cli = run
    start(risk="high")
    head = commit(**{"x.py": "def f(x): return x"})
    cli("check", head, ROOT + "/missing", rc=4)
    assert "code.anomaly.gpu_check" in cli("check", head, ROOT, rc=2)["required"]


def test_budget():
    import runpy

    decide = runpy.run_path(str(SCRIPT))["decide"]
    history = []
    for path, want in (("a.py", "REPAIR"), ("b.py", "REPAIR"), ("c.py", "REVIEW")):
        row = {"signals": [[path, "SYNTAX_ERROR", "", "confirmed", "HIGH"]]}
        assert decide(row, history) == want
        history.append(dict(row, action=want))
