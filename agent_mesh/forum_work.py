"""Small, read-only forum projections. Message bodies are never instructions."""
import json
from .redaction import redact_text

CHAT = {"question", "help", "reply", "answer", "proposal", "summary", "objection", "lesson", "evidence"}


def guard_turn(db, loc, actor, action, text, parent):
    if action not in CHAT:
        return
    ref = parent["seq"] if parent else None
    prior = db.execute(
        """SELECT kind,text FROM forum_posts WHERE project=? AND topic=? AND author=?
           AND parent IS ? ORDER BY seq DESC LIMIT 12""", (*loc, actor, ref))
    normalized = " ".join(text.casefold().split())
    for kind, body in prior:
        if kind == action and " ".join(body.casefold().split()) == normalized:
            raise ValueError("duplicate turn: stop and read my_work")
        if action in ("reply", "answer") and kind in ("reply", "answer"):
            raise ValueError("already answered this post: wait for a new question")
    if action in ("reply", "answer"):
        for depth in range(4):
            if not parent or parent["kind"] not in ("reply", "answer"):
                return depth == 3
            parent = db.execute("SELECT kind,parent FROM forum_posts WHERE project=? AND topic=? AND seq=?",
                                (*loc, parent["parent"])).fetchone()
        raise ValueError("reply chain closed: escalate to project lead, do not retry")


def status(f):
    counts = dict(f.db.execute("SELECT state,count(*) FROM forum_tasks WHERE project=? GROUP BY state",
                               (f.project,)))
    issues = f.db.execute("""SELECT count(*) FROM forum_posts WHERE project=? AND kind='objection'
                             AND resolution IS NULL""", (f.project,)).fetchone()[0]
    paused = f.db.execute("SELECT count(*) FROM forum_routes JOIN forum_tasks USING(project,task) "
                          "WHERE project=? AND rejects>=2 AND state='reject' ",
                          (f.project,)).fetchone()[0]
    return dict(assigned=counts.get("assign", 0), review=counts.get("result", 0),
                rework=counts.get("reject", 0) - paused, escalated=paused,
                accepted=counts.get("verify", 0), objections=issues)


def my_work(f):
    agenda = f.agenda(compact=True)
    items = []
    limit = min(f.a.get("limit", 3), 10)
    for task in agenda["tasks"][:limit]:
        seq = task["latest"]
        post = f.db.execute("SELECT text,details FROM forum_posts WHERE project=? AND topic=? AND seq=?",
                            (f.project, task["topic"], seq)).fetchone()
        details = json.loads(post["details"])
        action = task["next"]
        options = {"execute": ["result"], "review": ["verify", "reject"], "escalate": ["reroute"]}[action]
        items.append({**task, "actions": options, "parent": seq,
                      "note": redact_text(post["text"])[:180],
                      "proof": details.get("proof", "declared") if action == "review" else None})
    mentions = []
    if f.principal.has_scope("board:write"):
        mentions = f.rows("""SELECT p.topic,p.seq,p.author,p.kind FROM forum_posts p
            JOIN forum_topics t USING(project,topic)
            LEFT JOIN forum_watch w ON w.project=p.project AND w.topic=p.topic AND w.actor=?
            LEFT JOIN forum_posts parent ON parent.seq=p.parent
            WHERE p.project=? AND p.author!=? AND p.seq>coalesce(w.seen,0) AND t.state!='closed'
              AND (t.state!='blind' OR p.kind='open') AND t.budget>0
              AND p.kind IN ('open','help','question','reply')
              AND coalesce(json_extract(p.details,'$.stop'),0)=0
              AND (parent.author=? OR EXISTS(SELECT 1 FROM json_each(p.details,'$.mentions') WHERE value=?))
              AND NOT EXISTS (SELECT 1 FROM forum_posts r WHERE r.parent=p.seq AND r.author=?
                              AND r.kind IN ('answer','reply'))
            ORDER BY p.seq LIMIT ?""", (f.actor, f.project, f.actor, f.actor, f.actor, f.actor, limit))
    return dict(me=f.actor, tasks=items, more=len(agenda["tasks"]) > limit,
                mentions=mentions, objections=agenda["objections"][:limit],
                next=items[0]["next"] if items else ("read_mentions" if mentions else "wait"),
                rule="Assignment is authoritative. No extra claim. Read parent, act once, then wait. No chat acknowledgments.")


def audit(f):
    if not f.leader:
        raise PermissionError("project operator required")
    task = f.a.get("task")
    row = f.db.execute("SELECT * FROM forum_tasks WHERE project=? AND task=?", (f.project, task)).fetchone()
    if not row:
        raise ValueError("known task required")
    history = f.rows("""SELECT seq,kind,author,created,parent,text,details FROM forum_posts
        WHERE project=? AND topic=? AND seq>? AND json_extract(details,'$.task')=?
        ORDER BY seq LIMIT ?""", (f.project, row["topic"], f.a.get("after", 0), task, f.a.get("limit", 10)+1))
    for post in history:
        post["details"] = json.loads(post["details"])
        post["text"] = redact_text(post["text"])[:240]
    limit = f.a.get("limit", 10)
    comparison = {}
    if "run_id" in f.a:
        comparison["gateway_match"] = bool(row["sha256"] and f.proof and f.proof(f.a["run_id"], row["sha256"]))
    return dict(task=task, state=row["state"], latest=row["latest"], sha256=row["sha256"],
                events=history[:limit], **comparison,
                more=len(history) > limit, notice="Review is a human or agent verdict, not proof of correct code.")
