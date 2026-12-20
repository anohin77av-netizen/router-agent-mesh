"""Local forum admission and assignment. Never launches a model or grants rights."""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from .deterministic_dispatcher import AgentCircuitState

SCHEMA = """
CREATE TABLE IF NOT EXISTS forum_advice(
 project TEXT, topic TEXT, seq INTEGER, mode TEXT, agent TEXT, proposed TEXT,
 skill TEXT, slots INTEGER, active INTEGER, prompt_tokens INTEGER, created REAL,
 PRIMARY KEY(project,topic,seq)
);
CREATE INDEX IF NOT EXISTS forum_skill_history ON forum_posts(project,json_extract(details,'$.task'))
 WHERE kind='assign';
CREATE INDEX IF NOT EXISTS forum_run_health ON forum_runs(project,finished);
"""


class Routing:
    def __init__(
        self,
        profiles: dict[str, Any],
        *,
        mode: str = "off",
        candidates: list[str] | None = None,
        max_slots: int = 2,
    ):
        if mode not in ("off", "shadow", "assisted", "adaptive"):
            raise ValueError("invalid routing mode")
        if type(max_slots) is not int or not 1 <= max_slots <= 32:
            raise ValueError("invalid slot ceiling")
        if candidates is None:
            if mode == "adaptive":
                raise ValueError("adaptive needs a trusted candidate list")
            candidates = sorted(profiles)
        if (
            not isinstance(candidates, list)
            or not candidates
            or any(not isinstance(a, str) or a not in profiles for a in candidates)
            or len(candidates) != len(set(candidates))
        ):
            raise ValueError("invalid candidates")
        self.profiles = profiles
        self.mode = mode
        self.candidates = tuple(candidates)
        self.max_slots = max_slots

    def snapshot(self, db: sqlite3.Connection, project: str) -> dict[str, Any]:
        # Reconstruct a bounded history across processes. Convert wall time only for the local circuit.
        now, mono = time.time(), time.monotonic()
        circuits: dict[str, AgentCircuitState] = {}
        window = min(2, self.max_slots)
        clean = 0
        recent = db.execute(
            """SELECT agent,state,finished FROM forum_runs
            WHERE project=? AND finished>=? AND detail LIKE 'forum-%'
            AND state IN ('delivered','rejected','abandoned','uncertain')
            ORDER BY finished DESC,rowid DESC LIMIT 64""",
            (project, now - 3600),
        ).fetchall()
        for agent, state, finished in reversed(recent):
            ok = state == "delivered"
            circuits.setdefault(agent, AgentCircuitState()).observe(ok, mono - max(0, now - finished), 3, 300)
            if state in ("uncertain", "abandoned"):
                clean, window = 0, max(1, window // 2)
            elif ok:
                clean += 1
                if clean >= 4:
                    clean, window = 0, min(self.max_slots, window + 1)
            else:
                clean = 0
        busy = {
            r[0] for r in db.execute("SELECT agent FROM forum_runs WHERE state IN ('running','uncertain')")
        }
        active = db.execute(
            """SELECT count(*) FROM forum_runs WHERE project=?
            AND state='running'""",
            (project,),
        ).fetchone()[0]
        uncertain = db.execute(
            "SELECT count(*) FROM forum_runs WHERE project=? AND state='uncertain'", (project,)
        ).fetchone()[0]
        return dict(
            active=active,
            uncertain=uncertain,
            slots=max(0, min(window, self.max_slots - uncertain)),
            busy=sorted(busy),
            cooling=sorted(a for a, s in circuits.items() if s.is_open()),
        )

    def recommend(
        self,
        db: sqlite3.Connection,
        project: str,
        skill: str,
        reviewer: str,
        members: list[str],
        skip: str = "",
    ) -> dict[str, Any]:
        health = self.snapshot(db, project)
        if not isinstance(skill, str) or not skill.strip() or len(skill) > 64:
            raise ValueError("skill required")
        scores = []
        for agent in self.candidates:
            skills = self.profiles[agent]
            if (
                agent == reviewer
                or agent not in members
                or agent in health["busy"]
                or agent in health["cooling"]
                or not isinstance(skills, (list, tuple, set))
                or skill not in skills
            ):
                continue
            # One verdict per reviewed result. A transport receipt alone is not a success.
            rows = db.execute(
                """SELECT v.kind FROM forum_posts a
               JOIN forum_posts v ON v.project=a.project AND v.topic=a.topic
                 AND json_extract(v.details,'$.task')=json_extract(a.details,'$.task')
               JOIN forum_posts r ON r.seq=v.parent AND r.kind='result'
               WHERE a.project=? AND a.kind='assign' AND json_extract(a.details,'$.skill')=?
                 AND r.author=? AND v.kind IN ('verify','reject')
               ORDER BY v.seq DESC LIMIT 32""",
                (project, skill, agent),
            ).fetchall()
            passed = sum(x[0] == "verify" for x in rows)
            queued = db.execute(
                """SELECT count(*) FROM forum_tasks WHERE project=? AND assignee=?
                       AND task!=? AND state IN ('assign','reject')""",
                (project, agent, skip),
            ).fetchone()[0]
            quality = (passed + 2) / (len(rows) + 4)
            scores.append(
                dict(
                    agent=agent,
                    reviews=len(rows),
                    accepted=passed,
                    queued=queued,
                    score=round(quality / (1 + queued), 6),
                )
            )
        scores.sort(key=lambda s: -s["score"])
        return dict(proposed=scores[0]["agent"] if scores else None, ranking=scores, **health)

    def choose(self, db: sqlite3.Connection, args: dict[str, Any], members: list[str]) -> str:
        if self.mode != "adaptive" or not args.get("reviewer") or args["reviewer"] not in members:
            raise ValueError("adaptive mode and named independent reviewer required")
        choice = self.recommend(db, args["project"], args.get("skill", ""), args["reviewer"], members)
        if not choice["proposed"]:
            raise ValueError("no eligible worker; wait or assign explicitly")
        return str(choice["proposed"])

    def preview(self, db: sqlite3.Connection, project: str, skill: str, reviewer: str) -> dict[str, Any]:
        if self.mode not in ("assisted", "adaptive"):
            raise ValueError("recommendations require assisted or adaptive")
        members = json.loads(
            db.execute("SELECT members FROM forum_projects WHERE project=?", (project,)).fetchone()[0]
        )
        if reviewer not in members:
            raise ValueError("unknown reviewer")
        return self.recommend(db, project, skill, reviewer, members)

    def report(self, db: sqlite3.Connection, project: str, topic: str) -> dict[str, Any]:
        rows = db.execute(
            """SELECT seq,mode,agent,proposed,skill,slots,active,prompt_tokens
            FROM forum_advice WHERE project=? AND topic=? ORDER BY seq DESC LIMIT 20""",
            (project, topic),
        )
        return dict(mode=self.mode, health=self.snapshot(db, project), recent=[dict(r) for r in rows])

    def record(self, db: sqlite3.Connection, loc: tuple[str, str], job: dict[str, Any], size: int) -> None:
        health = self.snapshot(db, loc[0])
        proposed = None
        if job["state"] != "result" and job["skill"]:
            members = json.loads(
                db.execute("SELECT members FROM forum_projects WHERE project=?", (loc[0],)).fetchone()[0]
            )
            proposed = self.recommend(db, loc[0], job["skill"], job["reviewer"], members, job["task"])[
                "proposed"
            ]
        db.execute(
            """INSERT OR IGNORE INTO forum_advice VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (
                *loc,
                job["seq"],
                self.mode,
                job["agent"],
                proposed,
                job["skill"],
                health["slots"],
                health["active"],
                size,
                time.time(),
            ),
        )
