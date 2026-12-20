"""Operator-only bounded diagnostics. No task text or automatic retries."""
from __future__ import annotations

import sqlite3
import time
from typing import Any

from .liveness import observe

BLOCKERS = """
SELECT t.task,d.upstream,coalesce(u.latest,-1) AS generation,
 CASE WHEN u.task IS NULL THEN 'missing'
      WHEN r.rejects>=2 THEN 'escalated'
      WHEN u.state='result' AND c.task IS NOT NULL AND
       (c.passed IS NOT 1 OR c.seq IS NOT u.latest OR c.digest IS NOT u.sha256)
       THEN 'independent_check_required'
      ELSE u.state END reason,
 max(0,CAST(? - p.created AS INTEGER)) AS age_s,
 n.sent AS escalated_at
FROM task_dependencies d
JOIN forum_tasks t ON t.project=d.project AND t.task=d.task
JOIN forum_topics h ON h.project=t.project AND h.topic=t.topic
JOIN forum_posts p ON p.seq=t.latest
LEFT JOIN forum_tasks u ON u.project=d.project AND u.task=d.upstream
LEFT JOIN forum_routes r ON r.project=u.project AND r.task=u.task
LEFT JOIN forum_checks c ON c.project=u.project AND c.task=u.task
LEFT JOIN forum_block_notices n ON n.project=d.project AND n.task=d.task AND n.upstream=d.upstream
 AND n.generation=coalesce(u.latest,-1)
WHERE t.project=? AND t.topic=? AND h.state='open' AND t.state IN ('assign','result','reject')
 AND u.state IS NOT 'verify'
"""


def notice(db: sqlite3.Connection, loc: tuple[str, str], threshold: float) -> dict[str, Any] | None:
    now = time.time()
    db.execute("BEGIN IMMEDIATE")
    row = db.execute(BLOCKERS + " AND n.sent IS NULL AND p.created<=? ORDER BY p.created,t.task,d.upstream LIMIT 1",
                     (now, *loc, now - threshold)).fetchone()
    if not row:
        return None
    db.execute("INSERT INTO forum_block_notices VALUES(?,?,?,?,?)",
               (loc[0], row["task"], row["upstream"], row["generation"], now))
    return dict(state="escalate", task=row["task"], upstream=row["upstream"],
                reason=row["reason"], age_s=row["age_s"])


def diagnostics(db: sqlite3.Connection, loc: tuple[str, str], stale: float) -> dict[str, Any]:
    now = time.time()
    db.execute("BEGIN")
    held = db.execute("""SELECT count(*),coalesce(sum(error='missing_gateway_record'),0)
        FROM forum_runs WHERE project=? AND state='uncertain'""", (loc[0],)).fetchone()
    runs = []
    for row in db.execute("""SELECT topic,agent,detail,state,error,created FROM forum_runs
        WHERE project=? AND state IN ('uncertain','running')
        ORDER BY state DESC,created LIMIT 32""", (loc[0],)):
        age = max(0, int(now - row["created"]))
        missing = row["error"] == "missing_gateway_record"
        obs = observe(age, stale, gateway=True, missing=missing, unknown=row["state"] == "uncertain")
        runs.append(dict(topic=row["topic"], agent=row["agent"], run=row["detail"], age_s=age,
                         state=row["state"], liveness=obs.state, reason=obs.reason))
    return dict(project=loc[0], topic=loc[1], blocked_slots=held[0], missing_gateway_record=held[1],
                project_runs=runs, topic_dependencies=[dict(r) for r in db.execute(
                    BLOCKERS + " ORDER BY p.created,t.task,d.upstream LIMIT 32", (now, *loc))],
                action="Stop previous dispatcher. Inspect processes and side effects. For ACP use --recover RUN_ID in its topic. "
                       "Only after confirming safe termination use --abort-run RUN_ID." if held[0] else None)
