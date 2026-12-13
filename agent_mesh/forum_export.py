"""Sanitized evidence from one consistent forum snapshot."""

import json
import re
from pathlib import Path
from .events import redact_secrets

BAD = re.compile(
    r"""(?i)(?:\b[A-Z]:[\\/]|\\\\[^\\\s]+\\|/home/[^/\s"']+/|/Users/[^/\s"']+/|\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|gateway_tokens|LOCALAPPDATA|\.token\b|\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})\b|http://127\.0\.0\.1:\d+/#[A-Za-z0-9_-]{16,})"""
)


def assert_sanitized_export(obj):
    if isinstance(obj, dict):
        for key, value in obj.items():
            assert_sanitized_export(key)
            assert_sanitized_export(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            assert_sanitized_export(item)
    elif isinstance(obj, str) and BAD.search(obj):
        raise ValueError("export failed sanitization check")


def export_topic_bundle(op, topic, *, include_markdown=True):
    loc = op.project, topic
    with op.db() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT title,state FROM forum_topics WHERE project=? AND topic=?", loc).fetchone()
        if not row or row[1] == "blind":
            raise ValueError("unknown or unrevealed topic")
        meter = op.snapshot(topic)
        posts = []
        for r in db.execute(
            "SELECT seq,kind,author,text,parent,details,created,resolution FROM forum_posts WHERE project=? AND topic=? ORDER BY seq",
            loc,
        ):
            posts.append(dict(dict(r), details=json.loads(r["details"])))
        tasks = [
            dict(r)
            for r in db.execute("SELECT * FROM forum_tasks WHERE project=? AND topic=? ORDER BY latest", loc)
        ]
        receipts = [
            dict(r)
            for r in db.execute(
                """SELECT p.seq,p.author,r.digest FROM forum_posts p JOIN forum_receipts r ON p.author=r.actor AND p.seq=json_extract(r.response,'$.seq') WHERE p.project=? AND p.topic=? ORDER BY p.seq""",
                loc,
            )
        ]
    checks = meter.pop("runs")
    verified = dict(**meter, checks=checks, tasks=tasks, receipts=receipts)
    transcript = dict(
        project=op.project,
        topic=topic,
        title=row[0],
        state=row[1],
        posts=posts,
        token_used=meter["used"],
        token_limit=meter["limit"],
        token_unit=meter["unit"],
    )
    bundle = redact_secrets(dict(verified=verified, transcript=transcript))
    if include_markdown:
        title = re.sub(r"([^\w .-])", r"\\\1", " ".join(bundle["transcript"]["title"].splitlines()))
        bundle["summary_md"] = (
            f"# {title}\n\n{len(posts)} posts · {len(tasks)} tasks · {meter['used']} / {meter['limit']} cl100k_base\n\n"
            + "\n".join(f"- #{p['seq']} {p['author']} ({p['kind']})" for p in posts)
            + "\n"
        )
    assert_sanitized_export(bundle)
    return bundle


def write_bundle(op, topic, output):
    data = export_topic_bundle(op, topic)
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    for key in ("verified", "transcript"):
        (folder / (key + ".json")).write_text(
            json.dumps(data[key], ensure_ascii=False, indent=2), encoding="utf8"
        )
    (folder / "summary.md").write_text(data["summary_md"], encoding="utf8")
