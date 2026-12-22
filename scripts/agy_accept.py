"""Operator-only acceptance of immutable Git revisions. No gateway credentials."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

CHECKS = {
    "tests",
    "review",
    "code.anomaly.gpu_check",
    "mesh.cli.anomaly_check",
    "ops.runtime.anomaly_check",
}


def require(ok, msg="invalid contract"):
    if not ok:
        raise ValueError(msg)


def unique(items):
    require(len(items) == len(dict(items)), "duplicate key")
    return dict(items)


def read(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=unique
    )


def contract(t):
    require(
        set(t)
        == {
            "intent",
            "risk",
            "preserve",
            "scope",
            "expected_changes",
            "required",
            "dialect",
        }
    )
    require(t["intent"] in ("fix", "feature", "refactor", "migration", "agent", "docs"))
    require(t["risk"] in ("low", "medium", "high"))
    require(t["dialect"] in ("sqlite", "postgres", "mysql", "tsql"))
    for name in ("scope", "preserve", "required"):
        require(
            isinstance(t[name], list)
            and all(isinstance(s, str) and s.strip() for s in t[name])
        )
    require(set(t["required"]) <= CHECKS and 0 < len(t["scope"]) <= 64)
    require(isinstance(t["expected_changes"], list))
    for row in t["expected_changes"]:
        require(
            isinstance(row, list)
            and len(row) == 3
            and row[0] in t["scope"]
            and all(isinstance(k, str) for k in row)
        )
    return t


def git(repo, *args):
    env = {
        k: os.environ[k]
        for k in ("PATH", "SystemRoot", "TEMP", "TMP")
        if k in os.environ
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_NO_LAZY_FETCH="1",
    )
    return subprocess.run(
        ["git", "-C", repo, *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout


def revision(repo, sha):
    require(
        re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", sha), "full commit SHA required"
    )
    require(git(repo, "cat-file", "-t", sha).strip() == b"commit", "not a commit")
    return sha


def changes(repo, base, head):
    git(repo, "merge-base", "--is-ancestor", base, head)
    rows = git(
        repo,
        "diff-tree",
        "-r",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "-z",
        base,
        head,
    ).split(b"\0")
    require(1 < len(rows) <= 129 and len(rows) % 2 == 1, "empty or oversized diff")
    files, total = {}, 0
    for meta, name in zip(rows[::2], rows[1::2]):
        path = name.decode()
        mode, new, old_id, new_id, status = meta.decode().split()
        files[path] = None
        if status != "M" or mode != ":" + new or new not in ("100644", "100755"):
            continue
        pair = []
        for oid in (old_id, new_id):
            size = int(git(repo, "cat-file", "-s", oid))
            total += size
            require(size <= 2_000_000 and total <= 8_000_000, "input limit")
            text = git(repo, "cat-file", "blob", oid).decode("utf-8-sig")
            require("\0" not in text, "binary input")
            pair.append(text)
        files[path] = pair
    return files


def decide(plan, history):
    signals = plan["signals"]
    roots = sorted({tuple(s[:2]) for s in signals if s[3] == "confirmed"})
    if any(s[3] == "incomplete" for s in signals):
        return "REVIEW"
    if roots:
        attempts = [r for r in history if r["action"] == "REPAIR"]
        if len(attempts) >= 2 or any(
            tuple(s[:2]) in roots
            for r in attempts
            for s in r["signals"]
            if s[3] == "confirmed"
        ):
            return "REVIEW"
        return "REPAIR"
    return "VERIFY" if plan["required"] else "ACCEPT"


def emit(r, previous):
    active = [s for s in r["signals"] if s[3] not in ("info", "expected")]
    delta = [s for s in active if s not in previous]
    print(
        json.dumps(
            dict(
                report_id=r["report_id"],
                action=r["action"],
                head=r["head"],
                tier=["FAST", "VERIFY", "AUDIT"][r["level"]],
                required=r["required"],
                active=len(active),
                new=len(delta),
                delta=delta[:5],
            )
        )
    )
    return {"ACCEPT": 0, "VERIFY": 2, "REPAIR": 3, "REVIEW": 4}[r["action"]]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("state", type=Path)
    sub = p.add_subparsers(dest="op", required=True)
    init = sub.add_parser("start")
    for arg in ("repo", "base", "contract"):
        init.add_argument(arg)
    check = sub.add_parser("check")
    check.add_argument("head")
    check.add_argument("router")
    sub.add_parser("report").add_argument("id")
    sub.add_parser("attest").add_argument("evidence")
    a = p.parse_args()
    state = a.state.resolve()
    if a.op == "start":
        task = contract(read(a.contract))
        repo = str(Path(a.repo).resolve(strict=True))
        require(not state.is_relative_to(repo), "state must be outside target")
        task.update(repo=repo, base=revision(repo, a.base))
        state.touch(mode=0o600, exist_ok=False)
    require(state.is_file(), "missing operator state")
    with sqlite3.connect(state) as db:
        db.execute("BEGIN IMMEDIATE")
        if a.op == "start":
            db.execute("CREATE TABLE task(data TEXT)")
            db.execute("CREATE TABLE reports(id TEXT PRIMARY KEY, body TEXT)")
            db.execute("INSERT INTO task VALUES (?)", (json.dumps(task),))
            print(json.dumps(task))
            return 0
        task = json.loads(db.execute("SELECT data FROM task").fetchone()[0])
        if a.op == "report":
            print(
                db.execute("SELECT body FROM reports WHERE id=?", (a.id,)).fetchone()[0]
            )
            return 0
        history = []
        for row in db.execute("SELECT body FROM reports ORDER BY rowid"):
            entry = json.loads(row[0])
            entry.pop("raw", None)
            history.append(entry)
        prev = history[-1] if history else {}
        if a.op == "attest":
            proof = read(a.evidence)
            require(
                prev.get("action") == "VERIFY"
                and proof["report_id"] == prev["report_id"]
                and proof["head"] == prev["head"]
                and set(proof["checks"]) == set(prev["required"]),
                "wrong revision, report or obligations",
            )
            for name, item in proof["checks"].items():
                require(
                    Path(item["file"]).is_file()
                    and 0 < Path(item["file"]).stat().st_size <= 16_000_000
                    and item["passed"] is True
                    and re.fullmatch("[0-9a-f]{64}", item["sha256"]),
                    "missing or failed evidence",
                )
                payload = Path(item["file"]).read_bytes()
                require(
                    hashlib.sha256(payload).hexdigest() == item["sha256"],
                    "digest mismatch",
                )
                receipt = json.loads(
                    payload.decode("utf-8-sig"), object_pairs_hook=unique
                )
                require(
                    receipt["report_id"] == prev["report_id"]
                    and receipt["head"] == prev["head"]
                    and receipt["check"] == name
                    and receipt["passed"] is True
                    and isinstance(receipt["result"], dict)
                    and receipt["result"]
                    and receipt["complete"] is True
                    and receipt["verified_by"].strip(),
                    "receipt mismatch",
                )
                if name == "ops.runtime.anomaly_check":
                    require(receipt["isolated"] is True, "isolation required")
            prev = json.loads(
                db.execute(
                    "SELECT body FROM reports WHERE id=?", (prev["report_id"],)
                ).fetchone()[0]
            )
            r = dict(
                prev,
                action="ACCEPT",
                evidence=proof,
                required=[],
                parent=prev["report_id"],
            )
        else:
            head = revision(task["repo"], a.head)
            if prev.get("head") == head and prev["action"] != "REVIEW":
                return emit(prev, prev["signals"])
            task["floor"] = max((x["level"] for x in history), default=0)
            if any(x["action"] == "REVIEW" for x in history):
                task["required"] = sorted(set(task["required"]) | {"review"})
            files = changes(task["repo"], task["base"], head)
            script = Path(a.router).resolve(strict=True) / "scripts/agy_anomaly_plan.py"
            out = subprocess.run(
                [sys.executable, "-I", str(script)],
                cwd=script.parent,
                input=json.dumps(dict(task=task, files=files)).encode(),
                capture_output=True,
                timeout=90,
                check=True,
            )
            plan = json.loads(out.stdout)
            require(
                set(plan["required"]) <= CHECKS
                and plan["level"] in (0, 1, 2)
                and all(
                    s[3] in {"confirmed", "incomplete", "expected", "suspect", "info"}
                    for s in plan["signals"]
                )
                and set(plan["raw"]) <= set(files),
                "invalid router response",
            )
            action = decide(plan, history)
            r = dict(plan, task=task, head=head, action=action, paths=list(files))
        r["report_id"] = os.urandom(16).hex()
        db.execute(
            "INSERT INTO reports VALUES (?,?)",
            (r["report_id"], json.dumps(r, allow_nan=False)),
        )
        return emit(r, prev.get("signals", []))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(
            json.dumps(
                {
                    "action": "REVIEW",
                    "error": type(exc).__name__,
                    "reason": str(exc)[:180]
                    if type(exc) is ValueError
                    else "check input and environment",
                }
            )
        )
        sys.exit(4)
