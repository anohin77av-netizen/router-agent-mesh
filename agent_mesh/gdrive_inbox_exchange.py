"""Quarantined Google Drive file exchange bridge for Gemini Web / Argon.

Target repo path: agent_mesh/gdrive_inbox_exchange.py
Integrates with: scripts/argon_bridge.py, scripts/redaction.py, Mesh TaskService.

Invariants:
- Never exports credentials, session state, or production CAD files (.m3d/.a3d/.cdw).
- Atomic writes (.tmp -> fsync -> os.replace), MANIFEST.json written last.
- Ingest always goes into artifacts/argon/<task_id>/returned/ quarantine;
  never auto-overwrites repository files.
"""

from __future__ import annotations

from agent_mesh.safe_git import git_command, git_env

import difflib
import hashlib
import json
import os
import re
import secrets
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from .contracts.execution_contracts import (
    CleanupState,
    EvidenceReceipt,
    sha256_canonical,
    utc_now_iso,
)
from .redaction import scan_secrets


def default_drive_root(environ: dict[str, str] | None = None, *, os_name: str | None = None) -> Path:
    """Cross-platform Drive exchange root (env override -> Windows default / POSIX home dir)."""
    env = os.environ if environ is None else environ
    plat = os.name if os_name is None else os_name
    for var in ("MESH_GDRIVE_ROOT", "ROUTER_V6_DRIVE_ROOT"):
        raw = (env.get(var) or "").strip()
        if raw:
            return Path(raw).expanduser()
    if plat == "nt":
        return Path(r"I:\Мой диск\router_v6_argon")
    return Path.home() / "router_v6_argon"


DEFAULT_DRIVE_ROOT = default_drive_root()

ALLOWED_TEXT_SUFFIXES = frozenset(
    {
        ".py", ".md", ".txt", ".json", ".toml", ".yaml", ".yml",
        ".sql", ".ini", ".cfg", ".h", ".hpp", ".cpp", ".ps1",
        ".sh", ".diff", ".patch",
    }
)
FORBIDDEN_SUFFIXES = frozenset(
    {
        ".m3d", ".a3d", ".cdw", ".frw", ".spw", ".step", ".stp",
        ".igs", ".iges", ".dwg", ".dxf", ".env", ".pem", ".key",
        ".pfx", ".p12", ".sqlite", ".sqlite3", ".db", ".gdoc",
    }
)
_CONFLICT_COPY_RE = re.compile(r"\s\(\d+\)(?:\.[^.]+)?$")


class ExchangeError(RuntimeError):
    code: str = "GDRIVE_EXCHANGE_ERROR"


class SecretBlockedError(ExchangeError):
    code = "MK7_SECRET_BLOCKED"


class BoundaryViolationError(ExchangeError):
    code = "WORKSPACE_BOUNDARY_VIOLATION"


class ManifestIntegrityError(ExchangeError):
    code = "MANIFEST_INTEGRITY_ERROR"


class SourceMutatedError(ExchangeError):
    code = "SOURCE_MUTATED_DURING_PACK"


class TaskEvidenceSink(Protocol):
    """Minimal TaskService hook for registering quarantined Drive receipts."""

    def register_evidence_receipt(
        self,
        receipt: EvidenceReceipt,
        *,
        acceptance_state: str,
        quarantine_dir: str,
    ) -> None: ...


RedactionScannerFn = Callable[[str, str], list[str]]


def default_mk7_scanner(label: str, text: str) -> list[str]:
    """Fallback MK7 scanner; combine with scripts/redaction.py in production."""
    return scan_secrets(label, text)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{secrets.token_hex(6)}")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _git_info(worktree: Path) -> dict[str, str]:
    def _run(*args: str) -> str:
        res = subprocess.run(
            git_command(worktree, args[0], *args[1:]),
            env=git_env(), stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        return res.stdout.strip() if res.returncode == 0 else ""

    return {
        "git_head": _run("rev-parse", "HEAD"),
        "git_branch": _run("branch", "--show-current"),
        "git_status": _run("status", "--porcelain=v1", "-uall"),
    }


def _safe_rel_under_root(root: Path, candidate: Path) -> Path:
    root_res = root.resolve(strict=True)
    cand_res = candidate.resolve(strict=True)
    if not cand_res.is_relative_to(root_res):
        raise BoundaryViolationError(f"Path escapes workspace root: {candidate}")
    # Reject symlinks along intermediate components.
    cur = candidate
    while cur != root and cur != cur.parent:
        if cur.is_symlink():
            raise BoundaryViolationError(f"Symlink rejected in export path: {cur}")
        cur = cur.parent
    return cand_res.relative_to(root_res)


@dataclass(frozen=True, slots=True)
class PackLimits:
    max_files: int = 50
    max_file_bytes: int = 512 * 1024
    max_total_bytes: int = 5 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class IngestResult:
    task_id: str
    attempt_id: str
    status: str  # "QUARANTINED_READY" | "QUARANTINED_STALE"
    stale_files: tuple[str, ...]
    missing_files: tuple[str, ...]
    git_head_matched: bool
    quarantine_dir: Path
    diff_path: Path | None
    diff_sha256: str | None
    artifact_digest: str
    manifest_sha256: str
    receipt: EvidenceReceipt


class GoogleDriveInboxExchange:
    """Manages MK7-checked pack to Drive inbox and quarantined ingest from outbox."""

    def __init__(
        self,
        *,
        repo_root: Path,
        state_dir: Path,
        drive_root: Path = DEFAULT_DRIVE_ROOT,
        limits: PackLimits | None = None,
        redaction_scanner: RedactionScannerFn | None = None,
        task_sink: TaskEvidenceSink | None = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.state_dir = Path(state_dir).resolve()
        if self.state_dir.is_relative_to(self.repo_root):
            raise BoundaryViolationError("state_dir must reside outside repo_root")
        self.drive_root = Path(drive_root)
        self.inbox_root = self.drive_root / "inbox"
        self.outbox_root = self.drive_root / "outbox"
        self.artifacts_root = self.repo_root / "artifacts" / "argon"
        self.limits = limits or PackLimits()
        self.scanner = redaction_scanner or default_mk7_scanner
        self.task_sink = task_sink
        self._dedup_file = self.state_dir / "gdrive_ingested_digests.json"
        self._lock = threading.RLock()

    def pack_task(
        self,
        *,
        task_id: str,
        attempt_id: str,
        correlation_id: str,
        authority_epoch: int,
        worktree: Path,
        rel_files: list[str],
        prompt_markdown: str,
        trusted_false_positives: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Validate MK7/limits and atomically publish a task bundle to Drive inbox."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,96}", task_id) or ".." in task_id:
            raise ValueError(f"Invalid task_id for directory name: {task_id!r}")
        wt = Path(worktree).resolve(strict=True)
        if not wt.is_relative_to(self.repo_root):
            raise BoundaryViolationError("worktree must reside inside repo_root")
        if len(rel_files) > self.limits.max_files:
            raise ValueError(f"File count {len(rel_files)} exceeds limit {self.limits.max_files}")

        trusted = dict(trusted_false_positives or {})
        prompt_findings = self.scanner("PROMPT.md", prompt_markdown)
        if prompt_findings:
            raise SecretBlockedError(f"Secrets detected in PROMPT.md: {prompt_findings}")

        pre_bytes: dict[str, bytes] = {}
        pre_hashes: dict[str, str] = {}
        total_bytes = len(prompt_markdown.encode("utf-8"))

        for raw_rel in rel_files:
            src = wt / raw_rel
            rel = _safe_rel_under_root(wt, src)
            posix_rel = rel.as_posix()
            suffix = src.suffix.lower()
            if suffix in FORBIDDEN_SUFFIXES or src.name.lower().startswith(".env"):
                raise BoundaryViolationError(f"Forbidden file type for Drive export: {posix_rel}")
            if suffix not in ALLOWED_TEXT_SUFFIXES:
                raise BoundaryViolationError(f"File suffix not in Drive allowlist: {posix_rel}")

            data = src.read_bytes()
            if len(data) > self.limits.max_file_bytes:
                raise ValueError(f"File {posix_rel} exceeds max_file_bytes")
            total_bytes += len(data)
            if total_bytes > self.limits.max_total_bytes:
                raise ValueError("Bundle exceeds max_total_bytes limit")

            digest = _sha256_bytes(data)
            findings = self.scanner(posix_rel, data.decode("utf-8", errors="replace"))
            if findings:
                pinned = trusted.get(posix_rel)
                if pinned != digest:
                    raise SecretBlockedError(
                        f"MK7 secret findings in {posix_rel} without matching SHA-256 trust pin: {findings}"
                    )
            pre_bytes[posix_rel] = data
            pre_hashes[posix_rel] = digest

        # Re-verify source immutability before writing anywhere.
        for posix_rel, expected_sha in pre_hashes.items():
            actual_sha = _sha256_bytes((wt / posix_rel).read_bytes())
            if actual_sha != expected_sha:
                raise SourceMutatedError(f"File mutated during pack: {posix_rel}")

        if wt != self.repo_root and wt.parent != self.repo_root / ".worktrees":
            raise BoundaryViolationError("Unregistered Git workspace")
        git_meta = _git_info(wt)
        canonical_snap = "".join(
            f"{p}\0{pre_hashes[p]}\n" for p in sorted(pre_hashes)
        ).encode("utf-8")
        prompt_bytes = prompt_markdown.encode("utf-8")

        manifest_body: dict[str, Any] = {
            "manifest_schema_version": 2,
            "task_id": task_id,
            "attempt_id": attempt_id,
            "correlation_id": correlation_id,
            "authority_epoch": int(authority_epoch),
            "created_at_utc": utc_now_iso(),
            "source_worktree": wt.relative_to(self.repo_root).as_posix(),
            "git_head": git_meta["git_head"],
            "git_branch": git_meta["git_branch"],
            "git_status_clean": git_meta["git_status"] == "",
            "prompt_sha256": _sha256_bytes(prompt_bytes),
            "files": dict(sorted(pre_hashes.items())),
            "snapshot_sha256": _sha256_bytes(canonical_snap),
            "redaction_report": {
                "passed": True,
                "findings_count": 0,
                "trusted_sha_pins": {k: v for k, v in trusted.items() if k in pre_hashes},
            },
            "limits_checked": {
                "total_files": len(pre_hashes),
                "total_bytes": total_bytes,
                "max_files": self.limits.max_files,
                "max_bytes": self.limits.max_total_bytes,
            },
        }
        manifest_body["manifest_sha256"] = sha256_canonical(manifest_body)
        manifest_bytes = json.dumps(
            manifest_body, ensure_ascii=False, indent=2, sort_keys=True
        ).encode("utf-8")

        # Write local reference copy first, then Drive inbox; MANIFEST.json is always LAST.
        for target_root in (self.artifacts_root / task_id / "packed", self.inbox_root / task_id):
            for posix_rel, data in pre_bytes.items():
                _atomic_write_bytes(target_root / "context" / posix_rel, data)
            _atomic_write_bytes(target_root / "PROMPT.md", prompt_bytes)
            _atomic_write_bytes(target_root / "MANIFEST.json", manifest_bytes)

        return manifest_body

    def verify_manifest(self, manifest_path: Path) -> dict[str, Any]:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ManifestIntegrityError("MANIFEST.json must be a JSON object")
        claimed = raw.get("manifest_sha256")
        if not isinstance(claimed, str) or len(claimed) != 64:
            raise ManifestIntegrityError("Missing or invalid manifest_sha256")
        body = {k: v for k, v in raw.items() if k != "manifest_sha256"}
        if sha256_canonical(body) != claimed:
            raise ManifestIntegrityError("MANIFEST.json digest mismatch (tampered)")
        files = raw.get("files")
        if not isinstance(files, dict):
            raise ManifestIntegrityError("MANIFEST.json missing files map")
        canonical_snap = "".join(f"{p}\0{files[p]}\n" for p in sorted(files)).encode("utf-8")
        if _sha256_bytes(canonical_snap) != raw.get("snapshot_sha256"):
            raise ManifestIntegrityError("snapshot_sha256 mismatch")
        return raw

    def ingest_response(
        self,
        *,
        task_id: str,
        response_source: Path,
        proposed_files: dict[str, str] | None = None,
        schema_digest: str,
    ) -> IngestResult:
        """Copy response into quarantine, verify freshness against MANIFEST, generate diff, register receipt."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,96}", task_id) or ".." in task_id:
            raise BoundaryViolationError(f"Invalid task_id for ingest: {task_id!r}")
        packed_dir = self.artifacts_root / task_id / "packed"
        manifest = self.verify_manifest(packed_dir / "MANIFEST.json")
        if manifest.get("task_id") != task_id:
            raise ManifestIntegrityError(
                f"MANIFEST task_id {manifest.get('task_id')!r} does not match requested {task_id!r}"
            )
        wt = (self.repo_root / manifest["source_worktree"]).resolve()
        if not wt.is_relative_to(self.repo_root):
            raise BoundaryViolationError("Manifest source_worktree escapes repo_root")

        src = Path(response_source).resolve(strict=True)
        quarantine_dir = self.artifacts_root / task_id / "returned"
        raw_dir = quarantine_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)

        # Copy response into quarantine without touching repo files.
        copied_hashes: dict[str, str] = {}
        if src.is_file():
            if src.is_symlink():
                raise BoundaryViolationError(f"Symlink response_source is forbidden: {src}")
            dst = raw_dir / src.name
            data = src.read_bytes()
            _atomic_write_bytes(dst, data)
            copied_hashes[src.name] = _sha256_bytes(data)
        else:
            for item in sorted(src.rglob("*")):
                if (
                    item.is_dir()
                    or item.is_symlink()
                    or item.name.startswith(".")
                    or _CONFLICT_COPY_RE.search(item.name)
                ):
                    continue
                rel = item.relative_to(src)
                data = item.read_bytes()
                _atomic_write_bytes(raw_dir / rel, data)
                copied_hashes[rel.as_posix()] = _sha256_bytes(data)
        if not copied_hashes:
            raise ExchangeError(f"No valid response files found in {src}")

        # Freshness check: compare MANIFEST hashes and git_head against live worktree.
        stale: list[str] = []
        missing: list[str] = []
        for posix_rel, expected_sha in manifest["files"].items():
            if Path(posix_rel).is_absolute() or ".." in Path(posix_rel).parts:
                raise BoundaryViolationError(f"Invalid path in MANIFEST files: {posix_rel!r}")
            live_file = (wt / posix_rel).resolve()
            if not live_file.is_relative_to(wt):
                raise BoundaryViolationError(f"MANIFEST file escapes worktree: {posix_rel!r}")
            if not live_file.is_file():
                missing.append(posix_rel)
                continue
            if _sha256_bytes(live_file.read_bytes()) != expected_sha:
                stale.append(posix_rel)

        if wt != self.repo_root and wt.parent != self.repo_root / ".worktrees":
            raise BoundaryViolationError("Unregistered Git workspace")
        live_git = _git_info(wt)
        git_head_matched = (not manifest["git_head"]) or (live_git["git_head"] == manifest["git_head"])

        # Generate unified diff strictly inside quarantine against packed baseline.
        diff_path: Path | None = None
        diff_sha256: str | None = None
        if proposed_files:
            diff_chunks: list[str] = []
            ctx_root = (packed_dir / "context").resolve()
            for posix_rel, new_text in sorted(proposed_files.items()):
                rel_obj = Path(posix_rel)
                if rel_obj.is_absolute() or ".." in rel_obj.parts or ":" in posix_rel:
                    raise BoundaryViolationError(f"Invalid path in proposed_files: {posix_rel!r}")
                base_copy = (ctx_root / rel_obj).resolve()
                if not base_copy.is_relative_to(ctx_root):
                    raise BoundaryViolationError(f"proposed_files path escapes context: {posix_rel!r}")
                old_lines = (
                    base_copy.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                    if base_copy.is_file()
                    else []
                )
                new_lines = new_text.splitlines(keepends=True)
                diff_chunks.extend(
                    difflib.unified_diff(
                        old_lines,
                        new_lines,
                        fromfile=f"a/{posix_rel}",
                        tofile=f"b/{posix_rel}",
                    )
                )
            diff_bytes = "".join(diff_chunks).encode("utf-8")
            diff_path = quarantine_dir / "returned.diff"
            _atomic_write_bytes(diff_path, diff_bytes)
            diff_sha256 = _sha256_bytes(diff_bytes)

        is_fresh = (not stale) and (not missing) and git_head_matched
        status = "QUARANTINED_READY" if is_fresh else "QUARANTINED_STALE"

        artifact_digest = sha256_canonical(
            {
                "task_id": task_id,
                "copied_hashes": copied_hashes,
                "diff_sha256": diff_sha256,
            }
        )
        report = {
            "task_id": task_id,
            "attempt_id": manifest["attempt_id"],
            "status": status,
            "git_head_expected": manifest["git_head"],
            "git_head_actual": live_git["git_head"],
            "git_head_matched": git_head_matched,
            "stale_files": stale,
            "missing_files": missing,
            "diff_sha256": diff_sha256,
            "artifact_digest": artifact_digest,
            "manifest_sha256": manifest["manifest_sha256"],
            "ingested_at_utc": utc_now_iso(),
        }
        _atomic_write_bytes(
            quarantine_dir / "INGEST_REPORT.json",
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8"),
        )

        receipt = EvidenceReceipt(
            receipt_id=f"rcpt_{secrets.token_hex(12)}",
            task_id=task_id,
            attempt_id=manifest["attempt_id"],
            requested_name="exchange.gdrive.ingest",
            canonical_id="exchange.gdrive.ingest",
            schema_digest=schema_digest,
            input_digest=manifest["manifest_sha256"],
            output_digest=artifact_digest,
            authority_epoch=int(manifest["authority_epoch"]),
            outcome=status,
            cleanup_state=CleanupState.NOT_APPLICABLE,
            stop_confirmed=True,
            complete_tree=True,
            manifest_sha256=manifest["manifest_sha256"],
            artifact_digest=artifact_digest,
            verifier_verdict="PASS" if is_fresh else "STALE",
            verifier_digest=sha256_canonical(report),
        )
        if self.task_sink is not None:
            self.task_sink.register_evidence_receipt(
                receipt,
                acceptance_state=status,
                quarantine_dir=str(quarantine_dir),
            )

        return IngestResult(
            task_id=task_id,
            attempt_id=manifest["attempt_id"],
            status=status,
            stale_files=tuple(stale),
            missing_files=tuple(missing),
            git_head_matched=git_head_matched,
            quarantine_dir=quarantine_dir,
            diff_path=diff_path,
            diff_sha256=diff_sha256,
            artifact_digest=artifact_digest,
            manifest_sha256=manifest["manifest_sha256"],
            receipt=receipt,
        )


class GoogleDriveOutboxWatcher:
    """Stabilized, deduplicated watcher over I:\\Мой диск\\router_v6_argon\\outbox\\{task_id}."""

    def __init__(
        self,
        exchange: GoogleDriveInboxExchange,
        *,
        schema_digest: str,
        poll_interval_s: float = 2.0,
    ) -> None:
        self.exchange = exchange
        self.schema_digest = schema_digest
        self.poll_interval_s = float(poll_interval_s)
        self._fingerprints: dict[str, tuple[int, int]] = {}
        self._dedup_path = exchange.state_dir / "gdrive_watcher_dedup.json"
        self._stop_event = threading.Event()

    def _load_seen(self) -> set[str]:
        if not self._dedup_path.is_file():
            return set()
        data = json.loads(self._dedup_path.read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()

    def _save_seen(self, seen: set[str]) -> None:
        _atomic_write_bytes(
            self._dedup_path,
            json.dumps(sorted(seen), indent=2).encode("utf-8"),
        )

    def _dir_signature(self, folder: Path) -> tuple[int, int] | None:
        files = [
            p for p in sorted(folder.rglob("*"))
            if p.is_file() and not p.name.startswith(".") and not _CONFLICT_COPY_RE.search(p.name)
        ]
        if not files:
            return None
        # Defer if any temporary file from sync/writer is still present.
        if any(p.suffix == ".tmp" or ".tmp." in p.name for p in folder.rglob("*")):
            return None
        total_size = sum(p.stat().st_size for p in files)
        max_mtime_ns = max(p.stat().st_mtime_ns for p in files)
        return total_size, max_mtime_ns

    def poll_once(self) -> list[IngestResult]:
        if not self.exchange.outbox_root.is_dir():
            return []
        seen = self._load_seen()
        results: list[IngestResult] = []
        for task_dir in sorted(self.exchange.outbox_root.iterdir()):
            if not task_dir.is_dir():
                continue
            task_id = task_dir.name
            packed_manifest = self.exchange.artifacts_root / task_id / "packed" / "MANIFEST.json"
            if not packed_manifest.is_file():
                continue
            sig = self._dir_signature(task_dir)
            if sig is None:
                continue
            prev = self._fingerprints.get(task_id)
            self._fingerprints[task_id] = sig
            if prev != sig:
                # Require two consecutive identical scans before ingest (sync stabilization).
                continue

            manifest_sha = self.exchange.verify_manifest(packed_manifest)["manifest_sha256"]
            dedup_key = f"{task_id}:{manifest_sha}:{sig[0]}:{sig[1]}"
            if dedup_key in seen:
                continue

            res = self.exchange.ingest_response(
                task_id=task_id,
                response_source=task_dir,
                schema_digest=self.schema_digest,
            )
            seen.add(dedup_key)
            self._save_seen(seen)
            results.append(res)
        return results

    def run_forever(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval_s)

    def stop(self) -> None:
        self._stop_event.set()
