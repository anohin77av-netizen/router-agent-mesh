"""Observer runtime and owner-published pool observation protocol for Agent Mesh.

Invariants:
- Owner-published: The owner of AcpSessionPool publishes atomic snapshots of pool slots.
- Bounded and atomic: Writes to temporary file and renames to `<state>/observer/pools/<id>.json`.
- TTL and Staleness: Each publication carries `observed_at`, `ttl_s`, and `expires_at`.
  If current_time > expires_at, reader surfaces availability='stale'.
- Decoupled I/O: File I/O happens outside the pool slot lock; publication errors do not
  disrupt agent turn execution, queueing, or lifecycle.
- Strict Read-Only: GUI reader never instantiates or starts the pool or scheduler.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import secrets
import tempfile
import threading
import time
from typing import Any

logger = logging.getLogger(__name__)

MAX_OBSERVATION_FILE_BYTES = 524288  # 512 KiB cap
DEFAULT_POOL_TTL_S = 30.0
DEFAULT_PUBLISH_INTERVAL_S = 5.0


class PoolObservationPublisher:
    """Owner-side background or on-demand publisher of session pool state."""

    def __init__(
        self,
        pool: Any,
        state_dir: str | Path,
        *,
        instance_id: str | None = None,
        ttl_s: float = DEFAULT_POOL_TTL_S,
        publish_interval_s: float = DEFAULT_PUBLISH_INTERVAL_S,
    ) -> None:
        self.pool = pool
        self.state_dir = Path(state_dir).resolve()
        self.instance_id = instance_id or getattr(pool, "instance_id", None) or f"pool_{secrets.token_hex(6)}"
        self.ttl_s = float(ttl_s)
        self.publish_interval_s = float(publish_interval_s)

        self._seq_lock = threading.Lock()
        self._sequence = 0
        self._committed_sequence = 0
        self._epoch = int(time.time())
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._out_dir = self.state_dir / "observer" / "pools"
        self._target_file = self._out_dir / f"{self.instance_id}.json"

    @property
    def target_file(self) -> Path:
        return self._target_file

    def publish_once(self, *, is_final: bool = False) -> dict[str, Any] | None:
        """Capture pool snapshot under pool lock, format envelope, write atomically outside lock."""
        with self._seq_lock:
            if self._stop_event.is_set() and not is_final:
                return None
            self._sequence += 1
            seq = self._sequence
        try:
            raw_snapshot = self.pool.observer_snapshot()
        except Exception as exc:
            logger.warning("Failed to capture pool observer snapshot: %s", exc)
            return None

        now = time.time()
        expires_at = now + (0.0 if is_final else self.ttl_s)
        envelope = {
            "schema_version": 1,
            "instance_id": self.instance_id,
            "owner_epoch": self._epoch,
            "publication_sequence": seq,
            "observed_at": now,
            "ttl_s": self.ttl_s,
            "expires_at": expires_at,
            "is_final": is_final,
            "status": "shutdown" if is_final else "active",
            "slots": raw_snapshot.get("slots", []),
            "slot_count": raw_snapshot.get("slot_count", 0),
        }

        temp_path: Path | None = None
        try:
            payload = json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8")
            if len(payload) > MAX_OBSERVATION_FILE_BYTES:
                logger.error("Pool observation size %d exceeds cap %d", len(payload), MAX_OBSERVATION_FILE_BYTES)
                return None

            self._out_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self._out_dir, delete=False, suffix=".tmp") as tf:
                tf.write(payload)
                temp_path = Path(tf.name)

            with self._seq_lock:
                if seq <= self._committed_sequence or (self._stop_event.is_set() and not is_final):
                    temp_path.unlink(missing_ok=True)
                    return None
                temp_path.replace(self._target_file)
                self._committed_sequence = seq
            return envelope
        except Exception as exc:
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            logger.warning("Failed to write pool observation file: %s", exc)
            return None

    def start(self) -> None:
        """Start periodic publication in background daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self.publish_once()
                self._stop_event.wait(self.publish_interval_s)

        self._thread = threading.Thread(target=_loop, name=f"pool-pub-{self.instance_id}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop background publication and write final status."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self.publish_once(is_final=True)


class PoolObservationReader:
    """Thread-safe, read-only reader for owner-published pool observation files."""

    @staticmethod
    def read_latest_pool(state_dir: str | Path, *, now: float | None = None) -> dict[str, Any]:
        """Read the latest valid pool observation from state directory."""
        now_ts = time.time() if now is None else now
        base_dir = Path(state_dir).resolve() / "observer" / "pools"

        if not base_dir.exists() or not base_dir.is_dir():
            return {
                "supported": True,
                "availability": "unavailable",
                "reason": "Каталог наблюдений пула отсутствует на диске",
                "instance_id": None,
                "observed_at": None,
                "slots": [],
                "slot_count": 0,
            }

        candidates = [p for p in base_dir.glob("*.json") if p.is_file()]
        if not candidates:
            return {
                "supported": True,
                "availability": "unavailable",
                "reason": "Файлы опубликованных наблюдений пула отсутствуют",
                "instance_id": None,
                "observed_at": None,
                "slots": [],
                "slot_count": 0,
            }

        def _safe_mtime(p: Path) -> float:
            try:
                return p.stat().st_mtime
            except OSError:
                return -1.0

        # Pick candidate with latest mtime
        candidates.sort(key=_safe_mtime, reverse=True)
        target = candidates[0]

        try:
            content = target.read_text(encoding="utf-8")
            data = json.loads(content)
        except Exception as exc:
            return {
                "supported": True,
                "availability": "error",
                "reason": f"Ошибка чтения файла наблюдения пула: {exc}",
                "instance_id": None,
                "observed_at": None,
                "slots": [],
                "slot_count": 0,
            }

        expires_at = float(data.get("expires_at") or 0.0)
        is_stale = now_ts > expires_at
        is_final = bool(data.get("is_final") or data.get("status") == "shutdown")

        if is_final:
            availability = "stale"
            reason = "Пул завершил работу (shutdown)"
        elif is_stale:
            availability = "stale"
            reason = f"Срок действия публикации пула истёк (превышен TTL={data.get('ttl_s')}s)"
        else:
            availability = "available"
            reason = None

        return {
            "supported": True,
            "availability": availability,
            "reason": reason,
            "instance_id": data.get("instance_id"),
            "owner_epoch": data.get("owner_epoch"),
            "publication_sequence": data.get("publication_sequence"),
            "observed_at": data.get("observed_at"),
            "expires_at": expires_at,
            "ttl_s": data.get("ttl_s"),
            "status": data.get("status"),
            "slot_count": data.get("slot_count", len(data.get("slots", []))),
            "slots": data.get("slots", []),
        }
