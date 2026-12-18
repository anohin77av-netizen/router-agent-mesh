"""Local operator check for a specific immutable forum RESULT. No commands from posts."""

import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .runtime_config import is_leaf_context


def blocked(db: sqlite3.Connection, project: str, topic: str, task: str, seq: int, sha: str) -> bool:
    row = db.execute(
        """SELECT topic,seq,digest,passed FROM forum_checks
                       WHERE project=? AND task=?""",
        (project, task),
    ).fetchone()
    return row is not None and tuple(row) != (topic, seq, sha, 1)


def snapshot(db: sqlite3.Connection, key: tuple[str, str, str]) -> dict[str, Any]:
    row = db.execute(
        """SELECT t.latest,t.sha256,p.text,c.checker
        FROM forum_tasks t JOIN forum_posts p ON p.seq=t.latest
        JOIN forum_checks c ON c.project=t.project AND c.task=t.task
        WHERE t.project=? AND t.topic=? AND t.task=? AND c.topic=t.topic
        AND t.state='result' AND p.kind='result'""",
        key,
    ).fetchone()
    if not row or hashlib.sha256(row[2].encode()).hexdigest() != row[1]:
        raise ValueError("checked text result required")
    return dict(
        project=key[0], topic=key[1], task=key[2], seq=row[0], sha256=row[1], text=row[2], checker=row[3]
    )


def check_result(dispatcher: Any, task: str, path: Path, *, register: bool = False) -> dict[str, Any]:
    from .forum import valid_id

    if is_leaf_context() or not valid_id(task):
        raise PermissionError("local operator and valid task required")
    key = (*dispatcher.loc, task)
    source = path.read_bytes()
    if not source.strip() or len(source) > 262144:
        raise ValueError("invalid checker size")
    checker = hashlib.sha256(source).hexdigest()
    with dispatcher.op.db() as db:
        db.execute("BEGIN IMMEDIATE")
        if register:
            if db.execute("SELECT 1 FROM forum_tasks WHERE project=? AND task=?", (key[0], task)).fetchone():
                raise ValueError("register before assignment")
            db.execute(
                "INSERT INTO forum_checks(project,topic,task,checker) VALUES(?,?,?,?)", (*key, checker)
            )
            return {"task": task, "checker": checker}
        data = snapshot(db, key)
        if data["checker"] != checker:
            raise ValueError("checker changed")
        if not blocked(db, *key, data["seq"], data["sha256"]):
            return {"task": task, "seq": data["seq"], "passed": True}
    # Trusted operator code only. -I is import isolation, not a security sandbox.
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "check.py"
        script.write_bytes(source)
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", str(script.resolve())],
                cwd=tmp,
                input=json.dumps(data).encode(),
                timeout=60,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code = -1
    with dispatcher.op.db() as db:
        db.execute("BEGIN IMMEDIATE")
        if snapshot(db, key) != data:
            raise ValueError("result changed during verification")
        db.execute(
            """UPDATE forum_checks SET seq=?,digest=?,passed=?,exit_code=?,checked=strftime('%s','now')
                   WHERE project=? AND topic=? AND task=? AND (seq IS NOT ? OR passed IS NOT 1)""",
            (data["seq"], data["sha256"], int(code == 0), code, *key, data["seq"]),
        )
    return {"task": task, "seq": data["seq"], "passed": code == 0, "exit_code": code}
