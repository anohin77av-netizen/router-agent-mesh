#!/usr/bin/env python3
"""Unified diagnostic bundle exporter for Router Agent Mesh waves (P1 R3.1).

Exports raw, unsummarized delta artifacts from a mesh workspace state dir:
- worker_runs_delta.jsonl
- ledger_delta.json (tasks, attempts, evidence_receipts)
- tasks_delta.json (unified acceptance, status, wp1_contract)
- board_delta.json
- forum_delta.json (when forum_posts exist)
- junit/*.xml (when --junit-dir is supplied)
- manifest.json (hashes, sizes, consistency stats)
- secret_scan.json (MK7 gate; exits with code 2 on any finding)
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import sys
from typing import Any
import zipfile

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agent_mesh.redaction import redact_secrets, redact_text, scan_secrets  # noqa: E402

# A home directory on Windows, WSL, UNC, Linux or macOS. A name may contain spaces when the path goes on.
_USER_HOME_RE = re.compile(
    r"(?i)(?:(?:file:///)?[A-Za-z]:|/mnt/[a-z]|\\{2,}[^\\/\s\"']+\\+[^\\/\s\"']+|(?<![\w.]))"
    r"(?:\\+|/)(?:Users|home)(?:\\+|/)"
    r"(?:[^/\\:\"'\r\n,;<>|]+(?=[\\/])|[^/\\\"'\s,;<>|]+)"
)
# Account names too common to replace wherever they occur.
_GENERIC_NAMES = frozenset({"root", "user", "users", "admin", "administrator", "home", "runner", "public", "default"})


def _scrub_account_name(text: str) -> str:
    """The current account name outside a home path: D:\\Work\\name, URL-encoded paths, log lines."""
    name = Path.home().name
    if len(name) < 3 or name.lower() in _GENERIC_NAMES:
        return text
    escaped = re.escape(name)
    pattern = rf"(?:(?<![^\W_])|(?<=%5C)|(?<=%2F)){escaped}(?![^\W_])"
    return re.sub(pattern, "<USER>", text, flags=re.IGNORECASE)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_ts(raw: Any) -> float | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _sanitize_text(text: str, *, state_dir: Path, workspace_dir: Path | None) -> str:
    out = text
    replacements: list[tuple[str, str]] = []
    for label, base in (
        ("<STATE_DIR>", state_dir.resolve()),
        ("<WORKSPACE>", workspace_dir.resolve() if workspace_dir is not None else None),
        ("<USER_HOME>", Path.home().resolve()),
    ):
        if base is None:
            continue
        raw = str(base)
        fwd = raw.replace("\\", "/")
        esc = raw.replace("\\", "\\\\")
        esc2 = esc.replace("\\", "\\\\")
        uri = base.as_uri()
        replacements.extend((
            (uri, label),
            (esc2, label),
            (esc, label),
            (fwd, label),
            (raw, label),
        ))
    # Longest prefixes first so <STATE_DIR>/<WORKSPACE> beat <USER_HOME>.
    for needle, label in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        if needle:
            out = re.sub(re.escape(needle), label, out, flags=re.IGNORECASE)
    out = _USER_HOME_RE.sub("<USER_HOME>", out)
    return _scrub_account_name(out)


def _read_sqlite_rows(db_path: Path, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    if not db_path.is_file():
        return []
    uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=10.0)) as conn:
        conn.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in conn.execute(query, params).fetchall()]
        except sqlite3.OperationalError:
            return []


def _export_worker_runs(
    state_dir: Path, *, since_run_line: int, since_ts: float | None
) -> tuple[str, list[dict[str, Any]]]:
    src = state_dir / "bus_worker_runs.jsonl"
    if not src.is_file():
        return "", []
    out_lines: list[str] = []
    parsed_rows: list[dict[str, Any]] = []
    with src.open("r", encoding="utf-8", errors="replace") as fh:
        for idx, raw in enumerate(fh, start=1):
            if idx <= since_run_line:
                continue
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                out_lines.append(line)
                continue
            if not isinstance(obj, dict):
                out_lines.append(line)
                continue
            if since_ts is not None:
                row_ts = obj.get("ts") or obj.get("finished_at") or obj.get("started_at")
                ts_val: float | None = None
                if isinstance(row_ts, (int, float)):
                    ts_val = float(row_ts)
                elif isinstance(row_ts, str):
                    ts_val = _parse_iso_ts(row_ts)
                if ts_val is not None and ts_val < since_ts:
                    continue
            out_lines.append(json.dumps(obj, ensure_ascii=False))
            parsed_rows.append(obj)
    payload = ("\n".join(out_lines) + "\n") if out_lines else ""
    return payload, parsed_rows


def _export_ledger_delta(state_dir: Path, *, since_ts: float | None) -> dict[str, Any]:
    db_path = state_dir / "execution_ledger.sqlite3"
    tasks = _read_sqlite_rows(db_path, "SELECT * FROM tasks ORDER BY created_at_utc ASC")
    attempts = _read_sqlite_rows(db_path, "SELECT * FROM attempts ORDER BY started_at_utc ASC")
    receipts = _read_sqlite_rows(db_path, "SELECT * FROM evidence_receipts ORDER BY created_at_utc ASC")
    if since_ts is not None:
        tasks = [r for r in tasks if (_parse_iso_ts(r.get("updated_at_utc") or r.get("created_at_utc")) or 0.0) >= since_ts]
        task_ids = {str(r.get("task_id")) for r in tasks}
        attempts = [
            r for r in attempts
            if str(r.get("task_id")) in task_ids or (_parse_iso_ts(r.get("started_at_utc")) or 0.0) >= since_ts
        ]
        receipts = [
            r for r in receipts
            if str(r.get("task_id")) in task_ids or (_parse_iso_ts(r.get("created_at_utc")) or 0.0) >= since_ts
        ]
    return {"tasks": tasks, "attempts": attempts, "evidence_receipts": receipts}


def _export_tasks_delta(state_dir: Path, *, since_ts: float | None) -> list[dict[str, Any]]:
    db_path = state_dir / "tasks.sqlite3"
    rows = _read_sqlite_rows(db_path, "SELECT id, record FROM tasks ORDER BY id ASC")
    out: list[dict[str, Any]] = []
    for row in rows:
        try:
            rec = json.loads(str(row.get("record") or "{}"))
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        if since_ts is not None:
            ts_val = rec.get("updated_at") or rec.get("created_at")
            if isinstance(ts_val, (int, float)) and float(ts_val) < since_ts:
                continue
        out.append(rec)
    return out


def _export_board_delta(state_dir: Path, *, board_since_seq: int) -> list[dict[str, Any]]:
    db_path = state_dir / "message_board.sqlite3"
    return _read_sqlite_rows(
        db_path,
        "SELECT * FROM board_messages WHERE seq > ? ORDER BY seq ASC",
        (int(board_since_seq),),
    )


def _export_forum_delta(state_dir: Path, *, forum_topic: str | None) -> dict[str, Any]:
    db_path = state_dir / "message_board.sqlite3"
    if forum_topic:
        posts = _read_sqlite_rows(
            db_path,
            "SELECT * FROM forum_posts WHERE topic = ? ORDER BY seq ASC",
            (forum_topic,),
        )
        tasks = _read_sqlite_rows(
            db_path,
            "SELECT * FROM forum_tasks WHERE topic = ? ORDER BY task ASC",
            (forum_topic,),
        )
    else:
        posts = _read_sqlite_rows(db_path, "SELECT * FROM forum_posts ORDER BY seq ASC")
        tasks = _read_sqlite_rows(db_path, "SELECT * FROM forum_tasks ORDER BY task ASC")
    return {"topic_filter": forum_topic, "posts": posts, "tasks": tasks}


class BundleRefused(Exception):
    """The export was not started: continuing could publish files it did not create."""


def _scan_files(out_dir: Path, names: list[str]) -> dict[str, Any]:
    findings: list[str] = []
    scanned_files: list[str] = []
    for rel in sorted(names):
        scanned_files.append(rel)
        text = (out_dir / rel).read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_secrets(rel, text))
    return {
        "status": "PASS" if not findings else "FAIL",
        "files_scanned": len(scanned_files),
        "hits": len(findings),
        "findings": findings,
    }


def _compute_consistency_stats(
    worker_rows: list[dict[str, Any]],
    ledger_tasks: list[dict[str, Any]],
    task_records: list[dict[str, Any]],
) -> dict[str, int]:
    worker_ok_count = sum(
        1
        for r in worker_rows
        if str(r.get("status") or "").lower() == "ok" or r.get("cli_exit") == 0 or r.get("exit_code") == 0
    )
    ledger_accepted_count = sum(
        1 for t in ledger_tasks if str(t.get("acceptance_state") or "") == "ACCEPTED"
    )
    not_evaluated_count = sum(
        1 for t in task_records if str(t.get("acceptance") or "") == "not_evaluated"
    )
    divergence_count = abs(worker_ok_count - ledger_accepted_count)
    return {
        "worker_runs_count": len(worker_rows),
        "worker_ok_count": worker_ok_count,
        "ledger_tasks_count": len(ledger_tasks),
        "ledger_accepted_count": ledger_accepted_count,
        "tasks_not_evaluated_count": not_evaluated_count,
        "divergence_count": divergence_count,
    }


def export_wave_bundle(
    *,
    state_dir: Path,
    out_dir: Path,
    wave_id: str = "wave",
    since_run_line: int = 0,
    since_ts: float | None = None,
    board_since_seq: int = 0,
    forum_topic: str | None = None,
    junit_dir: Path | None = None,
    sanitize_paths: bool = False,
    zip_path: Path | None = None,
    workspace_dir: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Export wave bundle files into out_dir. Returns (exit_code, manifest)."""
    state_res = state_dir.expanduser().resolve()
    out_res = out_dir.expanduser().resolve()
    # Only files written by this run may end up in the bundle, so the directory must start empty.
    if out_res.exists() and (not out_res.is_dir() or any(out_res.iterdir())):
        raise BundleRefused(f"output directory is not empty: {out_res}")
    zp = zip_path.expanduser().resolve() if zip_path is not None else None
    if zp is not None and zp.exists():
        # A zip from an earlier run must not survive a failed one and be sent by mistake.
        if not zp.is_file() or not zipfile.is_zipfile(zp):
            raise BundleRefused(f"--zip points to something that is not a zip archive: {zp}")
        zp.unlink()
    out_res.mkdir(parents=True, exist_ok=True)

    worker_jsonl, worker_rows = _export_worker_runs(
        state_res, since_run_line=since_run_line, since_ts=since_ts
    )
    ledger_delta = _export_ledger_delta(state_res, since_ts=since_ts)
    tasks_delta = _export_tasks_delta(state_res, since_ts=since_ts)
    board_delta = _export_board_delta(state_res, board_since_seq=board_since_seq)
    forum_delta = _export_forum_delta(state_res, forum_topic=forum_topic)

    if sanitize_paths:
        redacted_worker_lines: list[str] = []
        for raw_ln in worker_jsonl.splitlines():
            try:
                redacted_worker_lines.append(
                    json.dumps(redact_secrets(json.loads(raw_ln)), ensure_ascii=False)
                )
            except json.JSONDecodeError:
                redacted_worker_lines.append(redact_secrets(raw_ln))
        worker_jsonl = ("\n".join(redacted_worker_lines) + "\n") if redacted_worker_lines else ""
        ledger_delta = redact_secrets(ledger_delta)
        tasks_delta = redact_secrets(tasks_delta)
        board_delta = redact_secrets(board_delta)
        forum_delta = redact_secrets(forum_delta)

    written_text: dict[str, str] = {
        "worker_runs_delta.jsonl": worker_jsonl,
        "ledger_delta.json": json.dumps(ledger_delta, ensure_ascii=False, indent=2) + "\n",
        "tasks_delta.json": json.dumps(tasks_delta, ensure_ascii=False, indent=2) + "\n",
        "board_delta.json": json.dumps(board_delta, ensure_ascii=False, indent=2) + "\n",
    }
    if forum_delta["posts"] or forum_delta["tasks"] or forum_topic is not None:
        written_text["forum_delta.json"] = json.dumps(forum_delta, ensure_ascii=False, indent=2) + "\n"

    produced: list[str] = list(written_text)
    for rel_name, content in written_text.items():
        if sanitize_paths:
            content = _sanitize_text(content, state_dir=state_res, workspace_dir=workspace_dir)
        (out_res / rel_name).write_text(content, encoding="utf-8")

    if junit_dir is not None and junit_dir.is_dir():
        junit_out = out_res / "junit"
        junit_out.mkdir(parents=True, exist_ok=True)
        for xml_file in sorted(junit_dir.glob("*.xml")):
            if not xml_file.is_file():
                continue
            dest = junit_out / xml_file.name
            produced.append("junit/" + xml_file.name)
            if sanitize_paths:
                xml_txt = xml_file.read_text(encoding="utf-8", errors="replace")
                xml_txt = _sanitize_text(
                    redact_text(xml_txt), state_dir=state_res, workspace_dir=workspace_dir
                )
                dest.write_text(xml_txt, encoding="utf-8")
            else:
                shutil.copy2(xml_file, dest)

    files_meta: list[dict[str, Any]] = []
    for path in sorted(out_res / name for name in produced):
        blob = path.read_bytes()
        files_meta.append(
            {
                "path": path.relative_to(out_res).as_posix(),
                "bytes": len(blob),
                "sha256": _sha256_bytes(blob),
            }
        )

    manifest = {
        "schema_version": "wave-bundle/1.0.0",
        "wave_id": wave_id,
        "generated_at_utc": _iso_utc_now(),
        "sanitized": bool(sanitize_paths),
        "filters": {
            "since_run_line": int(since_run_line),
            "since_ts": since_ts,
            "board_since_seq": int(board_since_seq),
            "forum_topic": forum_topic,
        },
        "stats": _compute_consistency_stats(worker_rows, ledger_delta["tasks"], tasks_delta),
        "files": files_meta,
    }
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    if sanitize_paths:
        manifest_text = _sanitize_text(manifest_text, state_dir=state_res, workspace_dir=workspace_dir)
    (out_res / "manifest.json").write_text(manifest_text, encoding="utf-8")

    produced.append("manifest.json")
    scan_result = _scan_files(out_res, produced)
    (out_res / "secret_scan.json").write_text(
        json.dumps(scan_result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    if scan_result["status"] != "PASS":
        # Fail closed: leave only the report of what was found, never the data that contains it.
        for name in produced:
            (out_res / name).unlink(missing_ok=True)
        if (out_res / "junit").is_dir() and not any((out_res / "junit").iterdir()):
            (out_res / "junit").rmdir()
    elif zp is not None:
        zp.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name in sorted([*produced, "secret_scan.json"]):
                zf.write(out_res / name, arcname=name)

    return (0 if scan_result["status"] == "PASS" else 2), manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export raw wave diagnostic bundle")
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--wave-id", default="wave")
    parser.add_argument("--since-run-line", type=int, default=0)
    parser.add_argument("--since-ts", type=float, default=None)
    parser.add_argument("--board-since-seq", type=int, default=0)
    parser.add_argument("--forum-topic", default=None)
    parser.add_argument("--junit-dir", type=Path, default=None)
    parser.add_argument("--workspace-dir", type=Path, default=None)
    parser.add_argument("--sanitize-paths", action="store_true")
    parser.add_argument("--zip", dest="zip_path", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        exit_code, manifest = export_wave_bundle(
            state_dir=args.state_dir,
            out_dir=args.out_dir,
            wave_id=args.wave_id,
            since_run_line=args.since_run_line,
            since_ts=args.since_ts,
            board_since_seq=args.board_since_seq,
            forum_topic=args.forum_topic,
            junit_dir=args.junit_dir,
            sanitize_paths=args.sanitize_paths,
            zip_path=args.zip_path,
            workspace_dir=args.workspace_dir,
        )
    except BundleRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    print(json.dumps({"exit_code": exit_code, "wave_id": manifest["wave_id"], "stats": manifest["stats"]}, ensure_ascii=False))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
