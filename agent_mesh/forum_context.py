"""Deterministic bounded context for one forum turn."""

import json
import re
from .events import redact_secrets
from .token_budget import estimate_tokens as tokens


def clean(text):
    return re.sub(r"(?i)(?:Bearer\s+|sk-)[^\s\"']+", "[redacted]", redact_secrets(text))


def build_turn_context(db, project, topic, event, *, context_tokens=1800, max_post_chars=360):
    if (
        type(context_tokens) is not int
        or not 256 <= context_tokens <= 8192
        or type(max_post_chars) is not int
        or not 64 <= max_post_chars <= 2000
    ):
        raise ValueError("invalid context limits")
    loc = (project, topic)
    title, state, budget, decision = db.execute(
        "SELECT title,state,budget,decision FROM forum_topics WHERE project=? AND topic=?", loc
    ).fetchone()
    blind = state == "blind"

    def post(seq):
        row = db.execute(
            "SELECT text FROM forum_posts WHERE project=? AND topic=? AND seq=? AND (?=0 OR kind='open')",
            (*loc, seq, blind),
        ).fetchone()
        return clean(row[0]) if row else None

    parent = event.get("parent")
    where = "FROM forum_posts WHERE project=? AND topic=? AND seq<? AND seq IS NOT ? AND (?=0 OR kind='open')"
    args = (*loc, event["seq"], parent, blind)
    total = db.execute("SELECT COUNT(*) " + where, args).fetchone()[0]

    def history():
        cursor = db.execute("SELECT seq,kind,author,text " + where + " ORDER BY seq DESC", args)
        try:
            while rows := cursor.fetchmany(16):
                yield from rows
        finally:
            cursor.close()

    c = dict(
        topic=dict(title=clean(title), state=state, budget=budget),
        question=dict(seq=event["seq"], kind=event["kind"], text=clean(event["text"])),
        reply_to=post(parent),
        decision=None,
        open_objections=[],
        active_tasks=[],
        recent_posts=[],
        omitted_posts=total,
    )

    def fits():
        return tokens(json.dumps(c, ensure_ascii=False)) <= context_tokens

    while not fits():
        obj, k = max(
            [(c, "reply_to"), (c["topic"], "title"), (c["question"], "text")],
            key=lambda x: len(x[0][x[1]] or ""),
        )
        n = len(obj[k])
        if n <= 2:
            raise ValueError("context core too large")
        obj[k] = obj[k][: n // 2] + "…"
    if decision is not None and not blind:
        c["decision"] = dict(seq=decision, text=post(decision))
        if not fits():
            c["decision"] = None
    if not blind:
        for seq, author, text in db.execute(
            "SELECT seq,author,text FROM forum_posts WHERE project=? AND topic=? AND kind='objection' AND resolution IS NULL ORDER BY seq",
            loc,
        ):
            c["open_objections"].append(
                dict(seq=seq, author=clean(author), text=clean(text)[:max_post_chars])
            )
            if not fits():
                c["open_objections"].pop()
        for task, assignee, resource, status, latest in db.execute(
            "SELECT task,assignee,resource,state,latest FROM forum_tasks WHERE project=? AND topic=? AND state!='verify' ORDER BY latest",
            loc,
        ):
            c["active_tasks"].append(
                dict(
                    task=clean(task),
                    assignee=clean(assignee),
                    resource=clean(resource),
                    state=status,
                    latest=latest,
                )
            )
            if not fits():
                c["active_tasks"].pop()
    for seq, kind, author, text in history():
        text = clean(text)
        if len(text) > max_post_chars:
            text = text[: max_post_chars - 1] + "…"
        c["recent_posts"].insert(0, dict(seq=seq, kind=kind, author=clean(author), text=text))
        c["omitted_posts"] -= 1
        if not fits():
            c["recent_posts"].pop(0)
            c["omitted_posts"] += 1
            break
    return c
