"""An offline, disposable copy of a real forum discussion."""

import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from .forum_export import assert_sanitized_export
from .forum_operator import Operator
from .forum_web import serve


class Offline:
    def run(self, *args):
        raise PermissionError("offline demo")


def hydrate_demo_operator(target_dir: Path) -> Operator:
    data = json.loads(
        Path(__file__).with_name("gui_assets").joinpath("demo_fixture.json").read_text(encoding="utf8")
    )
    assert_sanitized_export(data)
    project = data["project"]
    folder = Path(target_dir)
    if (folder / "message_board.sqlite3").exists():
        raise ValueError("demo requires a fresh directory")
    op = Operator(folder, folder, project, data["profiles"], transport=Offline())
    with op.db() as db:
        for t in data["topics"]:
            db.execute(
                "INSERT INTO forum_topics(project,topic,title,state,budget,decision) VALUES(?,?,?,?,?,?)",
                (project, t["topic"], t["title"], t["state"], t["budget"], t["decision"]),
            )
            db.execute("INSERT INTO forum_limits VALUES(?,?,?)", (project, t["topic"], t["cap"]))
        for p in data["posts"]:
            db.execute(
                "INSERT INTO forum_posts(project,topic,seq,author,kind,parent,text,details,created,resolution) VALUES(:project,:topic,:seq,:author,:kind,:parent,:text,:details,:created,:resolution)",
                dict(p, project=project, details=json.dumps(p["details"])),
            )
            digest = hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()
            db.execute(
                "INSERT INTO forum_receipts(actor,key,digest,response) VALUES(?,?,?,?)",
                (p["author"], "demo-" + str(p["seq"]), digest, json.dumps(dict(seq=p["seq"]))),
            )
        for run in data["runs"]:
            db.execute(
                "INSERT INTO forum_runs(project,topic,agent,seq,state,reserve,actual,created,error) VALUES(:project,:topic,:agent,:seq,:state,:reserve,:actual,:created,:error)",
                dict(run, project=project),
            )
    return op


def run_demo(*, state_dir=None, open_browser=True, port=0, duration_s=None):
    folder = Path(state_dir) if state_dir else Path(tempfile.mkdtemp(prefix="forum-demo-"))
    try:
        op = hydrate_demo_operator(folder)
        serve(op, dispatch=False, port=port, open_browser=open_browser, duration_s=duration_s)
    finally:
        if not state_dir:
            shutil.rmtree(folder, ignore_errors=True)
