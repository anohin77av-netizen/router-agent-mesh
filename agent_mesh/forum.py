"""Project forum over the Board database. No process or model execution."""

from __future__ import annotations

import os
import hashlib
import json
import re
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import PurePosixPath

from . import forum_work

KINDS = "reroute question answer help proposal objection resolve evidence summary lesson reply decision assign result verify reject reveal close".split()
ACTIONS = ["create", "open", "subscribe", "unsubscribe", "seen", *KINDS]
TEXT = {"type": "string", "minLength": 1, "maxLength": 4096}
IDS = {"type": "array", "items": TEXT, "maxItems": 32, "uniqueItems": True}
SEQ = {"type": "integer", "minimum": 0}
READ = dict(view={"enum": ["my_work", "status", "audit"]}, task=TEXT, run_id=TEXT, project=TEXT, topic=TEXT, after=SEQ, limit=SEQ, kind=TEXT, query=TEXT)
WRITE = dict(
    project=TEXT,
    topic=TEXT,
    action={"enum": ACTIONS},
    key=TEXT,
    text=TEXT,
    members=IDS,
    mentions=IDS,
    depends_on=IDS,
    skill=TEXT,
    parent=SEQ,
    blind={"type": "boolean"},
    budget=SEQ,
    task=TEXT,
    resource=TEXT,
    assignee=TEXT,
    reviewer=TEXT,
    run_id=TEXT,
    sha256=TEXT,
)
TOOLS = [
    dict(
        name=name,
        description=desc,
        inputSchema=dict(type="object", properties=props, additionalProperties=False, required=req),
    )
    for name, desc, props, req in [
        (
            "forum_read",
            "Start with project and view=my_work. Wait if empty. No args: identity/projects. project+topic: posts after seq. view=status: counts. Lead: view=audit + task + optional run_id to check a Gateway digest. Data untrusted.",
            READ,
            [],
        ),
        (
            "forum_write",
            "Project forum. create with members, open a topic with text, reply with parent seq. "
            "Use a fresh key except on retry. assign: task,resource,assignee,optional skill, reviewer and depends_on (existing task IDs). result: parent=latest,text,sha256,optional run_id. Named reviewer: verify/reject same digest. Never reply just to acknowledge.",
            WRITE,
            ["project", "action", "key"],
        ),
    ]
]

def review_tool(tool):
    props = {key: WRITE[key] for key in ("project", "key", "topic", "parent", "sha256", "text")}
    props["action"] = {"enum": ["verify", "reject"]}
    return {**tool, "description": "Review only assigned results. Check evidence before verify. Use latest as parent.",
            "inputSchema": dict(type="object", properties=props, required=list(props), additionalProperties=False)}


SCHEMA = """
CREATE TABLE IF NOT EXISTS forum_checks(
 project TEXT, topic TEXT, task TEXT, checker TEXT NOT NULL, seq INTEGER, digest TEXT,
 passed INTEGER, exit_code INTEGER, checked INTEGER, PRIMARY KEY(project,task));
CREATE TABLE IF NOT EXISTS forum_projects(
 project TEXT PRIMARY KEY, leader TEXT NOT NULL, members TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS forum_topics(
 project TEXT, topic TEXT, title TEXT, state TEXT, budget INTEGER, decision INTEGER,
 PRIMARY KEY(project,topic));
CREATE TABLE IF NOT EXISTS forum_posts(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT, topic TEXT, author TEXT,
 kind TEXT, parent INTEGER, text TEXT, details TEXT, created REAL, resolution INTEGER);
CREATE INDEX IF NOT EXISTS forum_stream ON forum_posts(project,topic,seq);
CREATE TABLE IF NOT EXISTS forum_watch(
 project TEXT,topic TEXT,actor TEXT,subscribed INTEGER DEFAULT 0,seen INTEGER DEFAULT 0,
 PRIMARY KEY(project,topic,actor));
CREATE TABLE IF NOT EXISTS forum_tasks(
 project TEXT,topic TEXT,task TEXT,resource TEXT,assignee TEXT,state TEXT,
 latest INTEGER,sha256 TEXT,PRIMARY KEY(project,task));
CREATE TABLE IF NOT EXISTS task_dependencies(
 project TEXT,task TEXT,upstream TEXT,PRIMARY KEY(project,task,upstream));
CREATE VIEW IF NOT EXISTS forum_blocked AS
 SELECT d.project,d.task FROM task_dependencies d LEFT JOIN forum_tasks t
 ON t.project=d.project AND t.task=d.upstream WHERE t.state IS NULL OR t.state!='verify';
CREATE TABLE IF NOT EXISTS forum_routes(
 project TEXT,task TEXT,reviewer TEXT NOT NULL,rejects INTEGER DEFAULT 0,
 PRIMARY KEY(project,task));
CREATE TABLE IF NOT EXISTS forum_receipts(
 actor TEXT,key TEXT,digest TEXT,response TEXT,PRIMARY KEY(actor,key));
"""


def check(condition, message):
    if not condition:
        raise ValueError(message)


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}", value)


def validate(a, write):
    fields = WRITE if write else READ
    check(isinstance(a, dict) and set(a) <= set(fields), "unknown field")
    for k, v in a.items():
        spec = fields[k]
        if spec is TEXT:
            check(isinstance(v, str) and v.strip() and len(v) <= 4096, "invalid " + k)
        elif spec is IDS:
            check(
                isinstance(v, list)
                and len(v) <= 32
                and all(isinstance(x, str) and 0 < len(x) <= 128 and x.isprintable() for x in v)
                and len(set(v)) == len(v),
                "invalid " + k,
            )
        elif spec is SEQ:
            check(type(v) is int and 0 <= v < 2**63, "invalid " + k)
        elif k == "blind":
            check(type(v) is bool, "invalid blind")
    for k in ("project", "topic", "key", "task"):
        if k in a:
            check(valid_id(a[k]), "invalid " + k)
    if not write and "view" in a:
        view = a["view"]
        check(view in READ["view"]["enum"] and "project" in a, "invalid view or missing project")
        keys = {"project", "view", "limit"}
        if view == "audit":
            keys.update(("task", "after", "run_id"))
        check(set(a) <= keys, "unsupported view filter")
    elif not write:
        check(not {"task", "run_id"}.intersection(a), "task and run_id require audit view")
    if write:
        op = a.get("action")
        check(op in ACTIONS and "key" in a and "project" in a, "action, project and key required")
        extra = {
            "create": {"members"},
            "open": {"blind", "budget"},
            "assign": {"skill", "depends_on", "assignee", "task", "resource", "reviewer"},
            "reroute": {"reviewer"},
            "result": {"sha256", "run_id"},
            "verify": {"sha256"},
            "reject": {"sha256"},
        }.get(op, set())
        allowed = {"project", "action", "key"} | extra
        if op != "create":
            allowed.add("topic")
            check("topic" in a, "topic required")
        if op == "seen":
            allowed.add("parent")
        elif op not in ("create", "subscribe", "unsubscribe"):
            allowed.update(("text", "mentions"))
            if op != "open":
                allowed.add("parent")
            check("text" in a, "text required")
        check(set(a) <= allowed, "field not applicable")
    check(1 <= a.get("limit", 40) <= 100, "limit must be 1..100")


def call(board, principal, args, write, *, roles=None, proof=None, before_write=None, choose_worker=None):
    review_only = principal.has_scope("forum:review") and not principal.has_scope("board:write")
    if not principal.has_scope("board:read") or (write and not (principal.has_scope("board:write") or review_only)):
        raise PermissionError("missing board scope")
    actor = principal.owner_id
    if not actor:
        raise PermissionError("missing owner")
    validate(args, write)
    if write and review_only and (args["action"] not in ("verify", "reject") or "mentions" in args):
        raise PermissionError("only assigned verify/reject is allowed")
    with closing(sqlite3.connect(board.db_path, timeout=10)) as db, db:
        db.row_factory = sqlite3.Row
        from .mesh_schema import ensure_schema
        ensure_schema(db, "forum_checks", SCHEMA)
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        f = Forum(db, principal, args)
        f.roles, f.proof = roles, proof
        if not write:
            return f.read()
        digest = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()
        prior = db.execute(
            "SELECT * FROM forum_receipts WHERE actor=? AND key=?", (actor, args["key"])
        ).fetchone()
        if prior:
            check(prior["digest"] == digest, "key reused with different request")
            return json.loads(prior["response"])
        selected = False
        if choose_worker and f.leader and args["action"] == "assign" and "assignee" not in args:
            f.a = {**args, "assignee": choose_worker(db, args, f.members)}
            selected = True
        if before_write is not None:
            before_write(db)
        result = f.write()
        if selected:
            result["assignee"] = f.a["assignee"]
        db.execute(
            "INSERT INTO forum_receipts VALUES(?,?,?,?)", (actor, args["key"], digest, json.dumps(result))
        )
        return result


class Forum:
    def __init__(self, db, principal, a):
        self.db, self.actor, self.principal, self.a = db, principal.owner_id, principal, a
        self.project, self.topic = a.get("project"), a.get("topic")
        self.loc = (self.project, self.topic)
        self.who = (*self.loc, self.actor)
        p = db.execute("SELECT * FROM forum_projects WHERE project=?", (self.project,)).fetchone()
        self.members = json.loads(p["members"]) if p else []
        if self.project and a.get("action") != "create" and self.actor not in self.members:
            raise PermissionError("project unavailable")
        self.lead = p["leader"] if p else None
        self.leader = bool(p and p["leader"] == self.actor and principal.role == "operator")
        self.t = db.execute("SELECT * FROM forum_topics WHERE project=? AND topic=?", self.loc).fetchone()

    def rows(self, sql, params):
        return [dict(r) for r in self.db.execute(sql, params)]

    def agenda(self, compact=False):
        """Rebuild the caller's next actions from durable state, even after Inbox TTL."""
        tasks = self.rows(
            """SELECT topic,task,latest,resource,state,sha256,assignee,reviewer,coalesce(rejects,0) rejects
            FROM forum_tasks LEFT JOIN forum_routes USING(project,task)
            WHERE project=? AND state!='verify' AND NOT EXISTS
            (SELECT 1 FROM forum_blocked b WHERE b.project=forum_tasks.project AND b.task=forum_tasks.task)
            ORDER BY latest""", (self.project,))
        queue = []
        for task in tasks:
            if task["rejects"] >= 2:
                if not self.leader:
                    continue
                task["next"] = "escalate"
            elif task["state"] == "result":
                if self.actor == task["assignee"] or task["reviewer"] not in (None, self.actor):
                    continue
                if not task["reviewer"] and not self.principal.has_scope("board:write"):
                    continue
                task["next"] = "review"
            else:
                if self.actor != task["assignee"] or not self.principal.has_scope("board:write"):
                    continue
                task["next"] = "execute"
            queue.append(task)
        pending = self.rows(
            """SELECT topic,seq,author FROM forum_posts
            WHERE project=? AND kind='objection' AND resolution IS NULL ORDER BY seq""",
            (self.project,),
        )
        addressed = [] if compact else self.rows(
            """SELECT p.topic,p.seq,p.author,p.kind
            FROM forum_posts p JOIN forum_topics t ON t.project=p.project AND t.topic=p.topic
            LEFT JOIN forum_watch w ON w.project=t.project AND w.topic=t.topic AND w.actor=?
            LEFT JOIN forum_posts parent ON parent.seq=p.parent
            WHERE p.project=? AND p.author!=? AND p.seq>coalesce(w.seen,0)
              AND (t.state!='blind' OR p.kind='open')
              AND (parent.author=? OR EXISTS(SELECT 1 FROM json_each(p.details,'$.mentions') WHERE value=?))
            ORDER BY p.seq LIMIT 100""",
            (self.actor, self.project, self.actor, self.actor, self.actor),
        )
        return {
            "tasks": queue if self.principal.has_scope("board:write") or self.principal.has_scope("forum:review") else [],
            "mentions": addressed,
            "objections": pending,
        }

    def read(self):
        a = self.a
        if a.get("view"):
            return getattr(forum_work, a["view"])(self)
        limit = a.get("limit", 40)
        if not self.project:
            check(not a, "project required for filters")
            return {
                "projects": [
                    r["project"]
                    for r in self.db.execute("SELECT * FROM forum_projects")
                    if self.actor in json.loads(r["members"])
                ],
                "me": self.actor,
            }
        if not self.topic:
            check(set(a) == {"project"}, "topic required for filters")
            return dict(
                members=self.members,
                me=self.actor,
                agenda=self.agenda(),
                topics=self.rows(
                    """
                SELECT t.*,coalesce(w.seen,0) seen,coalesce(w.subscribed,0) subscribed,
                (SELECT count(*) FROM forum_posts p WHERE p.project=t.project AND p.topic=t.topic
                 AND p.seq>coalesce(w.seen,0) AND (t.state!='blind' OR p.kind='open' OR p.author=?)) unread
                FROM forum_topics t LEFT JOIN forum_watch w ON w.project=t.project AND w.topic=t.topic
                 AND w.actor=? WHERE t.project=? ORDER BY t.topic""",
                    (self.actor, self.actor, self.project),
                ),
            )
        check(self.t, "unknown topic")
        posts = self.rows(
            """SELECT * FROM forum_posts WHERE project=? AND topic=? AND seq>?
            AND (?!='blind' OR kind='open' OR author=?) AND (? IS NULL OR kind=?)
            AND instr(lower(text),lower(?))>0 ORDER BY seq LIMIT ?""",
            (
                *self.loc,
                a.get("after", 0),
                self.t["state"],
                self.actor,
                a.get("kind"),
                a.get("kind"),
                a.get("query", ""),
                limit + 1,
            ),
        )
        for p in posts:
            p["details"] = json.loads(p["details"])
        return dict(
            topic=dict(self.t),
            posts=posts[:limit],
            more=len(posts) > limit,
            tasks=self.rows("SELECT * FROM forum_tasks LEFT JOIN forum_routes USING(project,task) WHERE project=? AND topic=?", self.loc),
            objections=[
                r[0]
                for r in self.db.execute(
                    """SELECT seq FROM forum_posts WHERE project=?
              AND topic=? AND kind='objection' AND resolution IS NULL""",
                    self.loc,
                )
            ],
        )

    def select_reviewer(self, assignee):
        reviewer = self.a.get("reviewer")
        candidates = [m for m in self.members if m != assignee]
        if self.roles is not None:
            candidates = [m for m in candidates if m in self.roles]
            candidates.sort(key=lambda m: (self.roles[m] != "reviewer", m == self.lead, m))
        elif not reviewer and self.lead in candidates:
            candidates = [self.lead]
        if not reviewer and candidates:
            reviewer = candidates[0]
        check(reviewer in candidates, "independent eligible reviewer required")
        return reviewer

    def write(self):
        a, db = self.a, self.db
        op = a["action"]
        if op == "create":
            if self.principal.role != "operator":
                raise PermissionError("operator required")
            self.members = sorted(set(a.get("members", [])) | {self.actor})
            check(
                not db.execute("SELECT 1 FROM forum_projects WHERE project=?", (self.project,)).fetchone(),
                "project already exists",
            )
            db.execute(
                "INSERT INTO forum_projects VALUES(?,?,?)",
                (self.project, self.actor, json.dumps(self.members)),
            )
            return {"project": self.project, "members": self.members}
        if op == "open":
            check(
                not self.t and 1 <= a.get("budget", max(12, len(self.members))) <= 500 and len(a["text"]) <= 240,
                "invalid or duplicate topic",
            )
            db.execute(
                "INSERT INTO forum_topics VALUES(?,?,?,?,?,NULL)",
                (*self.loc, a["text"], "blind" if a.get("blind") else "open", a.get("budget", max(12, len(self.members)))),
            )
        else:
            check(self.t, "unknown topic")
        parent = None
        if "parent" in a:
            parent = db.execute(
                "SELECT * FROM forum_posts WHERE project=? AND topic=? AND seq=?", (*self.loc, a["parent"])
            ).fetchone()
            check(
                parent
                and (
                    self.t["state"] != "blind" or parent["kind"] == "open" or parent["author"] == self.actor
                ),
                "invalid parent",
            )
        if op in ("seen", "subscribe", "unsubscribe"):
            db.execute("INSERT OR IGNORE INTO forum_watch(project,topic,actor) VALUES(?,?,?)", self.who)
            if op == "seen":
                check(parent and self.t["state"] != "blind", "require visible post after reveal")
                db.execute(
                    "UPDATE forum_watch SET seen=max(seen,?) WHERE project=? AND topic=? AND actor=?",
                    (a["parent"], *self.who),
                )
            else:
                db.execute(
                    "UPDATE forum_watch SET subscribed=? WHERE project=? AND topic=? AND actor=?",
                    (int(op == "subscribe"), *self.who),
                )
            return {"action": op}
        if op in ("decision", "assign", "close", "reveal", "reroute") and not self.leader:
            raise PermissionError("project operator required")
        targets = set(a.get("mentions", []))
        check(targets <= set(self.members), "unknown member")
        if op != "open":
            state = self.t["state"]
            check(state != "closed", "closed topic")
            if state == "blind":
                check(op in ("proposal", "reveal"), "blind round")
                if op == "proposal":
                    check(
                        not targets
                        and not parent
                        and not db.execute(
                            """SELECT 1 FROM forum_posts
                       WHERE project=? AND topic=? AND author=? AND kind='proposal'""",
                            self.who,
                        ).fetchone(),
                        "one private proposal per member",
                    )
            else:
                check(op != "reveal", "not blind")
        stop = False
        if not self.leader or parent:
            stop = forum_work.guard_turn(db, self.loc, self.actor, op, a["text"], parent)
        if op in ("reroute", "reply", "answer", "resolve", "decision", "result", "verify", "reject", "assign"):
            check(parent, "parent required")
        if op in forum_work.CHAT:
            check(self.t["budget"] > 0, "discussion budget exhausted")
            db.execute("UPDATE forum_topics SET budget=budget-1 WHERE project=? AND topic=?", self.loc)
        if op in ("decision", "close", "assign"):
            check(
                not db.execute(
                    """SELECT 1 FROM forum_posts WHERE project=? AND topic=?
                  AND kind='objection' AND resolution IS NULL""",
                    self.loc,
                ).fetchone(),
                "unresolved objections",
            )
        details = {k: a[k] for k in ("task", "resource", "assignee", "sha256", "mentions") if k in a}
        if stop:
            details["stop"] = True
        if op == "assign":
            if "skill" in a:
                check(valid_id(a["skill"]) and len(a["skill"]) <= 64, "invalid skill")
                details["skill"] = a["skill"]
            # New tasks may only reference existing immutable tasks, so no cycles.
            check(a.get("task"), "task required")
            for upstream in a.get("depends_on", []):
                check(upstream != a.get("task") and db.execute(
                    "SELECT 1 FROM forum_tasks WHERE project=? AND task=?", (self.project, upstream)
                ).fetchone(), "unknown or circular dependency")
                db.execute("INSERT INTO task_dependencies VALUES(?,?,?)", (self.project, a["task"], upstream))
            if a.get("depends_on"):
                details["depends_on"] = a["depends_on"]
            details["reviewer"] = self.select_reviewer(a.get("assignee"))
            if self.roles is not None:
                check(self.roles.get(a.get("assignee")) in ("worker", "operator"), "executor lacks write access")
        if op in ("result", "verify", "reject", "reroute"):
            task = db.execute("""SELECT * FROM forum_tasks LEFT JOIN forum_routes USING(project,task)
                WHERE project=? AND topic=? AND latest=?""", (*self.loc, a["parent"])).fetchone()
            check(task, "stale task: refresh my_work")
            if op == "verify":
                from .forum_evidence import blocked
                check(not blocked(db, *self.loc, task["task"], task["latest"], task["sha256"]),
                      "independent_check_required")
            if op != "reroute":
                check(re.fullmatch("[0-9a-f]{64}", a.get("sha256", "")), "invalid digest")
            if op == "result":
                check(not db.execute("SELECT 1 FROM forum_blocked WHERE project=? AND task=?",
                                     (self.project, task["task"])).fetchone(), "blocked_upstream")
                check(task["assignee"] == self.actor and task["state"] in ("assign", "reject"), "invalid executor")
            details["task"] = task["task"]
            if op == "reroute":
                check(task["state"] != "verify" and a.get("reviewer"), "active task and reviewer required")
                details["reviewer"] = self.select_reviewer(task["assignee"])
                db.execute("INSERT OR REPLACE INTO forum_routes VALUES(?,?,?,0)",
                           (self.project, task["task"], details["reviewer"]))
                targets.add(details["reviewer"] if task["state"] == "result" else task["assignee"])
            elif op == "result":
                check((task["rejects"] or 0) < 2, "paused: ask lead to reroute")
                details["proof"] = "declared"
                if "run_id" in a:
                    check(self.proof and self.proof(a["run_id"], a.get("sha256")), "gateway proof unavailable or mismatched")
                    details.update(proof="gateway_digest", run_id=a["run_id"])
            else:
                check(task["reviewer"] == self.actor or
                      (not task["reviewer"] and self.principal.has_scope("board:write")), "not assigned reviewer")
                if op == "reject":
                    db.execute("UPDATE forum_routes SET rejects=rejects+1 WHERE project=? AND task=?",
                               (self.project, task["task"]))
                    if task["rejects"] == 1:
                        targets.add(self.lead)
        now = time.time()
        seq = db.execute(
            """INSERT INTO forum_posts(project,topic,author,kind,parent,text,details,created)
            VALUES(?,?,?,?,?,?,?,?)""",
            (*self.who, op, a.get("parent"), a["text"], json.dumps(details), now),
        ).lastrowid
        if op == "resolve":
            check(
                parent["kind"] == "objection" and parent["author"] == self.actor and not parent["resolution"],
                "only author can resolve pending objection",
            )
            db.execute("UPDATE forum_posts SET resolution=? WHERE seq=?", (seq, a["parent"]))
        if op == "reveal":
            db.execute("UPDATE forum_topics SET state='open' WHERE project=? AND topic=?", self.loc)
        if op == "decision":
            check(parent["kind"] == "proposal" and not self.t["decision"], "require proposal and no decision")
            db.execute("UPDATE forum_topics SET decision=? WHERE project=? AND topic=?", (seq, *self.loc))
        if op == "close":
            check(
                self.t["decision"]
                and not db.execute(
                    """SELECT 1 FROM forum_tasks WHERE project=?
                AND topic=? AND state!='verify'""",
                    self.loc,
                ).fetchone(),
                "decision or verification missing",
            )
            db.execute("UPDATE forum_topics SET state='closed' WHERE project=? AND topic=?", self.loc)
        if op == "assign":
            check(
                parent["kind"] == "decision" and a.get("task") and a.get("assignee") in self.members,
                "assignment needs decision, task and member",
            )
            raw = a.get("resource", "")
            check(isinstance(raw, str), "invalid resource")
            norm_res = raw.replace("\\", "/")
            check(
                not re.match(r"^[A-Za-z]:", raw)
                and all(x not in ("", ".", "..") for x in norm_res.split("/")),
                "invalid resource",
            )
            path = PurePosixPath(norm_res.lower() if os.name == "nt" else norm_res)
            check(
                path.parts
                and not path.anchor
                and all(re.fullmatch(r"[\w. -]+", x) and not x.endswith((".", " ")) for x in path.parts),
                "invalid resource",
            )
            for r in db.execute(
                "SELECT task,resource,state FROM forum_tasks WHERE project=?", (self.project,)
            ):
                other_raw = r["resource"].replace("\\", "/")
                other = PurePosixPath(other_raw.lower() if os.name == "nt" else other_raw)
                check(
                    r["task"] != a["task"]
                    and (
                        r["state"] == "verify"
                        or not (path.is_relative_to(other) or other.is_relative_to(path))
                    ),
                    "task or resource conflict",
                )
            db.execute(
                "INSERT INTO forum_tasks VALUES(?,?,?,?,?,?,?,NULL)",
                (*self.loc, a["task"], norm_res, a["assignee"], op, seq),
            )
            db.execute("INSERT INTO forum_routes VALUES(?,?,?,0)", (self.project, a["task"], details["reviewer"]))
            targets.add(a["assignee"])
        if op in ("result", "verify", "reject"):
            if op != "result":
                check(
                    task["state"] == "result"
                    and task["assignee"] != self.actor
                    and a["sha256"] == task["sha256"],
                    "different reviewer and matching result required",
                )
            db.execute(
                "UPDATE forum_tasks SET latest=?,state=?,sha256=? WHERE project=? AND task=?",
                (seq, op, a["sha256"], self.project, task["task"]),
            )
        if op == "result" and task["reviewer"]:
            targets.add(task["reviewer"])
        elif op in ("reveal", "decision", "close", "result"):
            targets.update(self.members)
        if parent:
            targets.add(parent["author"])
        if op not in ("assign", "result", "verify", "reject", "reroute") and (op == "open" or self.t["state"] != "blind" or op == "reveal"):
            targets.update(
                r[0]
                for r in db.execute(
                    """SELECT actor FROM forum_watch WHERE
                project=? AND topic=? AND subscribed=1""",
                    self.loc,
                )
            )
        if stop:
            targets.clear()
        targets.discard(self.actor)
        if targets and not self.principal.has_scope("inbox:send") and not (op in ("verify", "reject") and self.principal.has_scope("forum:review")):
            raise PermissionError("missing inbox scope")
        for recipient in sorted(targets):
            db.execute(
                """INSERT INTO inbox_messages(msg_id,seq,channel,sender_owner,recipient,
                summary,status,created_at,expires_at) VALUES(?,
                (SELECT coalesce(max(seq),0)+1 FROM inbox_messages),?,?,?,?,'pending',?,?)""",
                (
                    "inbox_" + uuid.uuid4().hex,
                    "forum",
                    self.actor,
                    recipient,
                    json.dumps(dict(project=self.project, topic=self.topic, seq=seq, kind=op)),
                    now,
                    now + 86400,
                ),
            )
        receipt = {"seq": seq, "notifications": len(targets)}
        if stop:
            receipt["next"] = "wait"
        if op in ("assign", "reroute"):
            receipt["reviewer"] = details["reviewer"]
        if op == "reject" and task["rejects"] == 1:
            receipt["next"] = "escalate"
        return receipt
