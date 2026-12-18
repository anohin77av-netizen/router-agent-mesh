"""Fail-safe automatic projection of gateway and Desktop workflow events onto CodexMessageBoard."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .codex_message_board_mcp import CodexMessageBoard
from .redaction import redact_secrets


def project_board_event(
    state_dir: Path | str | None,
    *,
    channel: str,
    sender: str,
    role: str,
    summary: str,
    artifact_path: str | None = None,
    tags: Iterable[str] | None = None,
    ttl_s: float = 86400.0,
) -> bool:
    """Best-effort redacted board event write. Never raises to avoid breaking primary calls."""
    if state_dir is None:
        return False
    try:
        db_path = Path(state_dir) / "message_board.sqlite3"
        board = CodexMessageBoard(storage_path=db_path)
        clean_summary = str(redact_secrets(summary or "")).strip()
        if not clean_summary:
            return False
        if len(clean_summary) > 900:
            clean_summary = clean_summary[:897] + "..."
        clean_art = str(redact_secrets(artifact_path)).strip() if artifact_path else None
        clean_tags = [str(t)[:48] for t in (tags or ()) if str(t).strip()][:12]
        board.post(
            channel=str(channel).strip()[:128] or "worktree:wave",
            sender=str(sender).strip()[:128] or "gateway",
            role=str(role).strip()[:32] or "operator",
            summary=clean_summary,
            artifact_path=clean_art,
            tags=clean_tags or None,
            deduplicate=False,
            ttl_s=float(ttl_s),
        )
        return True
    except Exception:
        return False
