"""CLI wrapper (pack / ingest / watch) over GoogleDriveInboxExchange & scripts/redaction.py.

Target repo path: agent_mesh/gdrive_bridge_cli.py
Wired into: scripts/argon_bridge.py

Invariants:
- Fail-closed MK7: combines external scripts/redaction.py (when present/configured) with
  default_mk7_scanner; scanner errors or unexpected return types abort export.
- Strict SHA-pinned trust: --trust requires 'rel_path=sha256' (64 hex chars).
- Catalog-bound schema_digest: resolves exchange.gdrive.ingest digest via load_capability_catalog()
  instead of synthetic hardcoded hashes.
- Single SQLite ledger authority: delegates receipt persistence to ExecutionLedgerStore
  (no duplicate SQL, strict INSERT without silent overwrite, external state_dir boundary).
- WP1 guard: watch supports only --mode semi_auto (auto_stage is rejected fail-closed until WP4).
"""

from __future__ import annotations

import argparse
import importlib.util
import inspect
import json
import os
import re
import secrets
import signal
import sqlite3
import sys
from pathlib import Path
from typing import Any, Callable

from .contracts.capability_catalog import CatalogConflictError
from .contracts.catalog_loader import (
    DEFAULT_CATALOG_PATH,
    DEFAULT_SCHEMA_PATH,
    CatalogLoadError,
    load_capability_catalog,
)
from .contracts.execution_contracts import EvidenceReceipt
from .gdrive_inbox_exchange import (
    DEFAULT_DRIVE_ROOT,
    BoundaryViolationError,
    ExchangeError,
    GoogleDriveInboxExchange,
    GoogleDriveOutboxWatcher,
    PackLimits,
    RedactionScannerFn,
    default_mk7_scanner,
)
from .storage.ledger_init import (
    ExecutionLedgerStore,
    LedgerBoundaryError,
    LedgerError,
)

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]
INGEST_CAPABILITY_ID = "exchange.gdrive.ingest"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_MODE_INSTRUCTIONS: dict[str, str] = {
    "review": "Проведи строгий аудит кода и контрактов. Не изменяй рабочие файлы напрямую; верни структурированный отчёт и/или diff.",
    "audit": "Выполни архитектурный и security-аудит (MK1/MK4/MK7, конкурентность, отказы). Зафиксируй первопричины и риски.",
    "ideas": "Сгенерируй 3–7 ранжированных инженерных вариантов решения с компромиссами и критериями проверки.",
    "patch": "Подготовь минимальный точечный патч с сохранением публичных контрактов и негативных тестов.",
}

_CANDIDATE_REDACTION_FUNCS: tuple[str, ...] = (
    "scan_text",
    "scan_content",
    "find_secrets",
    "detect_secrets",
    "check_text",
    "scan_for_secrets",
    "redact",
)


class RedactionBridgeError(RuntimeError):
    """Raised when external scripts/redaction.py cannot be loaded or validated."""


def _default_external_state_dir(repo_root: Path) -> Path:
    env_state = os.environ.get("ROUTER_V6_STATE_DIR", "").strip()
    if env_state:
        return Path(env_state).expanduser().resolve()
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        base = Path(local_app_data) / "router_v6" / "state"
    else:
        base = Path.home() / ".router_v6_state"
    resolved = base.resolve()
    if resolved.is_relative_to(repo_root.resolve()):
        raise BoundaryViolationError(
            f"Default state_dir {resolved} falls inside repo_root {repo_root}; "
            "pass explicit --state-dir outside repo_root."
        )
    return resolved


def _normalize_external_findings(label: str, raw: Any) -> list[str]:
    """Fail-closed normalization of external redaction scanner output."""
    if raw is None or raw is False or raw == [] or raw == ():
        return []
    if raw is True:
        return [f"{label}:external_redaction_flagged"]
    if isinstance(raw, (list, tuple, set)):
        out: list[str] = []
        for idx, item in enumerate(raw):
            if isinstance(item, str):
                out.append(f"{label}:{item}")
            elif isinstance(item, dict):
                rule = item.get("rule") or item.get("rule_id") or item.get("type") or f"finding_{idx}"
                out.append(f"{label}:{rule}")
            else:
                out.append(f"{label}:{type(item).__name__}_{idx}")
        return out
    if isinstance(raw, dict):
        if raw.get("passed") is True and not raw.get("findings"):
            return []
        findings = raw.get("findings")
        if isinstance(findings, (list, tuple)):
            return _normalize_external_findings(label, findings)
        raise RedactionBridgeError(
            f"Unsupported dict return format from external redaction scanner: keys={sorted(raw)}"
        )
    raise RedactionBridgeError(
        f"Unsupported return type from external redaction scanner: {type(raw).__name__}"
    )


def _invoke_external_fn(fn: Callable[..., Any], label: str, text: str) -> Any:
    """Invoke external scanner with (label, text) or (text,) based on inspected signature."""
    sig = inspect.signature(fn)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    if has_varargs or len(positional) >= 2:
        return fn(label, text)
    if len(positional) == 1:
        kwargs: dict[str, Any] = {}
        if "generic" in sig.parameters:
            kwargs["generic"] = False
        res = fn(text, **kwargs)
        if isinstance(res, str):
            return ["redaction_modified_text"] if res != text else []
        return res
    raise RedactionBridgeError(
        f"External redaction function {fn.__name__} must accept (text) or (label, text)"
    )


def build_combined_redaction_scanner(
    *,
    repo_root: Path,
    redaction_script: Path | None = None,
    redaction_fn_name: str | None = None,
    require_external: bool = True,
) -> RedactionScannerFn:
    """Combine scripts/redaction.py with built-in default_mk7_scanner (defense in depth)."""
    script_path = (redaction_script or (repo_root / "scripts" / "redaction.py")).resolve()
    external_fn: Callable[..., Any] | None = None

    if script_path.is_file():
        spec = importlib.util.spec_from_file_location("router_v6_external_redaction", script_path)
        if spec is None or spec.loader is None:
            raise RedactionBridgeError(f"Cannot load module spec from {script_path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        if redaction_fn_name:
            cand = getattr(module, redaction_fn_name, None)
            if not callable(cand):
                raise RedactionBridgeError(
                    f"Callable {redaction_fn_name!r} not found in {script_path}"
                )
            external_fn = cand
        else:
            for name in _CANDIDATE_REDACTION_FUNCS:
                cand = getattr(module, name, None)
                if callable(cand):
                    external_fn = cand
                    break
            if external_fn is None:
                raise RedactionBridgeError(
                    f"Found {script_path}, but none of {_CANDIDATE_REDACTION_FUNCS} exist. "
                    "Pass --redaction-fn <callable_name> explicitly."
                )
    elif require_external:
        raise RedactionBridgeError(
            f"External redaction module not found at {script_path}. "
            "Provide --redaction-script or pass --allow-builtin-redaction-only explicitly."
        )

    def _combined(label: str, text: str) -> list[str]:
        findings = list(default_mk7_scanner(label, text))
        if external_fn is not None:
            raw = _invoke_external_fn(external_fn, label, text)
            findings.extend(_normalize_external_findings(label, raw))
        return findings

    return _combined


class SQLiteTaskEvidenceSink:
    """Adapts GoogleDriveInboxExchange to ExecutionLedgerStore without raw SQL duplication."""

    def __init__(self, db_path: Path, *, repo_root: Path) -> None:
        resolved_db = Path(db_path).expanduser().resolve()
        self.db_path = resolved_db
        try:
            self._store = ExecutionLedgerStore(
                state_dir=resolved_db.parent,
                repo_root=repo_root,
                db_filename=resolved_db.name,
                auto_init=False,
            )
        except LedgerBoundaryError as exc:
            raise BoundaryViolationError(str(exc)) from exc

    def register_evidence_receipt(
        self,
        receipt: EvidenceReceipt,
        *,
        acceptance_state: str,
        quarantine_dir: str,
    ) -> None:
        if not self._store.db_path.is_file():
            raise FileNotFoundError(
                f"Ledger DB not initialized at {self._store.db_path}; "
                "initialize execution_ledger.sqlite3 via ExecutionLedgerStore first."
            )
        self._store.record_evidence_receipt(
            receipt,
            task_state="QUARANTINED",
            acceptance_state=acceptance_state,
            reason_code=f"GDRIVE_INGEST:{Path(quarantine_dir).name}",
            actor="gdrive_bridge_cli",
        )


def resolve_ingest_schema_digest(
    args: argparse.Namespace,
    *,
    canonical_id: str = INGEST_CAPABILITY_ID,
) -> str:
    """Resolve schema_digest for exchange.gdrive.ingest via load_capability_catalog()."""
    explicit_digest = (getattr(args, "schema_digest", "") or "").strip().lower()
    if explicit_digest:
        if not _SHA256_HEX_RE.fullmatch(explicit_digest):
            raise ValueError("--schema-digest must be a 64-char lowercase hex SHA-256")
        return explicit_digest

    repo_root = Path(args.repo_root).expanduser().resolve()
    explicit_catalog = (getattr(args, "catalog", "") or "").strip()
    explicit_schema = (getattr(args, "catalog_schema", "") or "").strip()
    require_js = not bool(getattr(args, "allow_no_jsonschema", False))

    boundary_root: Path | None
    if explicit_catalog:
        raw_cat = Path(explicit_catalog)
        if raw_cat.is_absolute():
            catalog_path = raw_cat
            boundary_root = None
        else:
            catalog_path = repo_root / raw_cat
            boundary_root = repo_root

        if explicit_schema:
            raw_sch = Path(explicit_schema)
            schema_path = raw_sch if raw_sch.is_absolute() else (repo_root / raw_sch)
            if raw_sch.is_absolute():
                boundary_root = None
        else:
            schema_path = repo_root / "schemas" / "capability_record_1.0.0.json"
            if boundary_root is None and not schema_path.is_file():
                schema_path = DEFAULT_SCHEMA_PATH
    else:
        repo_catalog = repo_root / "config" / "wp1_capability_catalog.json"
        if repo_catalog.is_file():
            catalog_path = repo_catalog
            if explicit_schema:
                raw_sch = Path(explicit_schema)
                schema_path = raw_sch if raw_sch.is_absolute() else (repo_root / raw_sch)
                boundary_root = None if raw_sch.is_absolute() else repo_root
            else:
                schema_path = repo_root / "schemas" / "capability_record_1.0.0.json"
                boundary_root = repo_root
        else:
            # Isolated fixture/worktree without its own config/: load canonical package catalog.
            catalog_path = DEFAULT_CATALOG_PATH
            if explicit_schema:
                raw_sch = Path(explicit_schema)
                schema_path = raw_sch if raw_sch.is_absolute() else (DEFAULT_REPO_ROOT / raw_sch)
                boundary_root = None if raw_sch.is_absolute() else DEFAULT_REPO_ROOT
            else:
                schema_path = DEFAULT_SCHEMA_PATH
                boundary_root = DEFAULT_REPO_ROOT

    catalog = load_capability_catalog(
        catalog_path,
        schema_path=schema_path,
        repo_root=boundary_root,
        require_jsonschema=require_js,
    )
    record = catalog.resolve(canonical_id)
    if not record.schema_digest or not _SHA256_HEX_RE.fullmatch(record.schema_digest):
        raise CatalogLoadError(f"Resolved capability {canonical_id!r} has invalid schema_digest")
    return record.schema_digest


def _parse_trust_pins(
    trust_args: list[str],
    trust_pins_file: Path | None,
) -> dict[str, str]:
    pins: dict[str, str] = {}
    if trust_pins_file is not None:
        raw = json.loads(trust_pins_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("--trust-pins-file must contain a JSON object {posix_rel_path: sha256}")
        for k, v in raw.items():
            if not isinstance(k, str) or not isinstance(v, str) or not _SHA256_HEX_RE.fullmatch(v):
                raise ValueError(f"Invalid SHA-256 pin in {trust_pins_file} for key {k!r}")
            pins[Path(k).as_posix()] = v

    for entry in trust_args:
        if "=" not in entry:
            raise ValueError(
                f"Unpinned --trust {entry!r} is forbidden (fail-closed MK7). "
                "Use --trust '<rel_path>=<64-hex-sha256>' or --trust-pins-file."
            )
        rel_str, digest = entry.rsplit("=", 1)
        rel_norm = Path(rel_str.strip()).as_posix()
        digest_norm = digest.strip().lower()
        if not rel_norm or not _SHA256_HEX_RE.fullmatch(digest_norm):
            raise ValueError(f"Invalid --trust format {entry!r}; expected rel_path=<64-hex-sha256>")
        pins[rel_norm] = digest_norm
    return pins


def _normalize_rel_files(repo_root: Path, worktree: Path, raw_files: list[str]) -> list[str]:
    wt_res = worktree.resolve(strict=True)
    repo_res = repo_root.resolve(strict=True)
    normalized: list[str] = []
    for item in raw_files:
        p = Path(item)
        if p.is_absolute():
            cand = p.resolve(strict=True)
        elif (wt_res / p).exists():
            cand = (wt_res / p).resolve(strict=True)
        elif (repo_res / p).exists():
            cand = (repo_res / p).resolve(strict=True)
        else:
            raise FileNotFoundError(f"Context file not found: {item}")
        if not cand.is_relative_to(wt_res):
            raise BoundaryViolationError(f"File {cand} is outside target worktree {wt_res}")
        normalized.append(cand.relative_to(wt_res).as_posix())
    return normalized


def _compose_prompt(
    *,
    task_id: str,
    attempt_id: str,
    mode: str,
    brief_path: Path | None,
    prompt_text: str | None,
) -> str:
    if brief_path is not None:
        body = brief_path.read_text(encoding="utf-8").strip()
    elif prompt_text is not None:
        body = prompt_text.strip()
    else:
        raise ValueError("Either --brief or --prompt-text is required for pack")
    if not body:
        raise ValueError("Prompt/brief content cannot be empty")
    mode_note = _MODE_INSTRUCTIONS.get(mode, _MODE_INSTRUCTIONS["review"])
    return (
        f"# TASK: {task_id}\n"
        f"- attempt_id: `{attempt_id}`\n"
        f"- mode: `{mode}`\n\n"
        f"## Режим: {mode}\n"
        f"{mode_note}\n\n"
        f"## Задание\n"
        f"{body}\n"
    )


def _build_exchange(args: argparse.Namespace) -> GoogleDriveInboxExchange:
    repo_root = Path(args.repo_root).resolve()
    state_dir = (
        Path(args.state_dir).expanduser().resolve()
        if args.state_dir
        else _default_external_state_dir(repo_root)
    )
    drive_root = Path(args.drive_root)
    scanner = build_combined_redaction_scanner(
        repo_root=repo_root,
        redaction_script=Path(args.redaction_script) if args.redaction_script else None,
        redaction_fn_name=args.redaction_fn or None,
        require_external=not bool(args.allow_builtin_redaction_only),
    )
    sink = (
        SQLiteTaskEvidenceSink(Path(args.ledger_db), repo_root=repo_root)
        if getattr(args, "ledger_db", None)
        else None
    )
    limits = PackLimits(
        max_files=getattr(args, "max_files", 50),
        max_file_bytes=getattr(args, "max_file_bytes", 512 * 1024),
        max_total_bytes=getattr(args, "max_total_bytes", 5 * 1024 * 1024),
    )
    return GoogleDriveInboxExchange(
        repo_root=repo_root,
        state_dir=state_dir,
        drive_root=drive_root,
        limits=limits,
        redaction_scanner=scanner,
        task_sink=sink,
    )


def _cmd_pack(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    worktree = Path(args.worktree).resolve() if args.worktree else repo_root
    exch = _build_exchange(args)

    attempt_id = args.attempt_id or f"att_{secrets.token_hex(8)}"
    correlation_id = args.correlation_id or f"corr_{secrets.token_hex(8)}"
    rel_files = _normalize_rel_files(repo_root, worktree, args.files)
    trust_pins = _parse_trust_pins(
        args.trust or [],
        Path(args.trust_pins_file) if args.trust_pins_file else None,
    )
    prompt_md = _compose_prompt(
        task_id=args.task_id,
        attempt_id=attempt_id,
        mode=args.mode,
        brief_path=Path(args.brief) if args.brief else None,
        prompt_text=args.prompt_text,
    )

    manifest = exch.pack_task(
        task_id=args.task_id,
        attempt_id=attempt_id,
        correlation_id=correlation_id,
        authority_epoch=int(args.authority_epoch),
        worktree=worktree,
        rel_files=rel_files,
        prompt_markdown=prompt_md,
        trusted_false_positives=trust_pins,
    )
    summary = {
        "ok": True,
        "command": "pack",
        "task_id": manifest["task_id"],
        "attempt_id": manifest["attempt_id"],
        "git_head": manifest["git_head"],
        "files_count": len(manifest["files"]),
        "snapshot_sha256": manifest["snapshot_sha256"],
        "manifest_sha256": manifest["manifest_sha256"],
        "inbox_dir": str(exch.inbox_root / args.task_id),
        "packed_ref_dir": str(exch.artifacts_root / args.task_id / "packed"),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    schema_digest = resolve_ingest_schema_digest(args)
    exch = _build_exchange(args)
    source = Path(args.source) if args.source else (exch.outbox_root / args.task_id)

    proposed_files: dict[str, str] | None = None
    if args.proposed_json:
        raw = json.loads(Path(args.proposed_json).read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw.items()
        ):
            raise ValueError("--proposed-json must be a JSON object {posix_rel_path: file_text}")
        proposed_files = raw

    res = exch.ingest_response(
        task_id=args.task_id,
        response_source=source,
        proposed_files=proposed_files,
        schema_digest=schema_digest,
    )
    summary = {
        "ok": res.status == "QUARANTINED_READY",
        "command": "ingest",
        "task_id": res.task_id,
        "attempt_id": res.attempt_id,
        "status": res.status,
        "schema_digest": schema_digest,
        "git_head_matched": res.git_head_matched,
        "stale_files": list(res.stale_files),
        "missing_files": list(res.missing_files),
        "quarantine_dir": str(res.quarantine_dir),
        "diff_path": str(res.diff_path) if res.diff_path else None,
        "diff_sha256": res.diff_sha256,
        "artifact_digest": res.artifact_digest,
        "manifest_sha256": res.manifest_sha256,
        "receipt_id": res.receipt.receipt_id,
        "receipt_sha256": res.receipt.receipt_sha256,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if res.status == "QUARANTINED_READY" else 2


def _cmd_watch(args: argparse.Namespace) -> int:
    if args.watch_mode != "semi_auto":
        raise ValueError(
            f"Unsupported watch mode {args.watch_mode!r} in WP1; "
            "only 'semi_auto' (quarantine ingest without auto-apply) is allowed."
        )
    schema_digest = resolve_ingest_schema_digest(args)
    exch = _build_exchange(args)
    watcher = GoogleDriveOutboxWatcher(
        exch,
        schema_digest=schema_digest,
        poll_interval_s=float(args.poll_interval),
    )

    def _emit(results: list[Any]) -> None:
        for res in results:
            event = {
                "event": "gdrive_ingested",
                "task_id": res.task_id,
                "attempt_id": res.attempt_id,
                "status": res.status,
                "schema_digest": schema_digest,
                "artifact_digest": res.artifact_digest,
                "quarantine_dir": str(res.quarantine_dir),
                "receipt_id": res.receipt.receipt_id,
            }
            print(json.dumps(event, ensure_ascii=False), flush=True)

    if args.once:
        _emit(watcher.poll_once())
        return 0

    def _handle_stop(signum: int, _frame: Any) -> None:
        watcher.stop()

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    print(
        json.dumps(
            {
                "event": "gdrive_watcher_started",
                "mode": args.watch_mode,
                "schema_digest": schema_digest,
                "outbox_root": str(exch.outbox_root),
                "poll_interval_s": watcher.poll_interval_s,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    while not watcher._stop_event.is_set():
        _emit(watcher.poll_once())
        watcher._stop_event.wait(watcher.poll_interval_s)
    return 0


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT), help="Repository root path")
    parser.add_argument(
        "--state-dir",
        default="",
        help="External state_dir outside repo_root (default: ROUTER_V6_STATE_DIR or LOCALAPPDATA)",
    )
    parser.add_argument(
        "--drive-root",
        default=os.environ.get("ARGON_DRIVE_ROOT", str(DEFAULT_DRIVE_ROOT)),
        help="Mounted Google Drive root (default: I:\\Мой диск\\router_v6_argon)",
    )
    parser.add_argument("--redaction-script", default="", help="Path to scripts/redaction.py")
    parser.add_argument(
        "--redaction-fn",
        default="",
        help="Explicit callable name in scripts/redaction.py (overrides auto-discovery)",
    )
    parser.add_argument(
        "--allow-builtin-redaction-only",
        action="store_true",
        help="Allow fallback to built-in MK7 scanner only if scripts/redaction.py is absent",
    )


def _add_catalog_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--catalog",
        default="",
        help="Path to capability catalog JSON (default: config/wp1_capability_catalog.json)",
    )
    parser.add_argument(
        "--catalog-schema",
        default="",
        help="Path to CapabilityRecord JSON Schema (default: schemas/capability_record_1.0.0.json)",
    )
    parser.add_argument(
        "--allow-no-jsonschema",
        action="store_true",
        help="Skip JSON Schema validation only if jsonschema package is unavailable",
    )
    parser.add_argument(
        "--schema-digest",
        default="",
        help="Optional explicit 64-hex schema_digest override (resolved from catalog when omitted)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argon_bridge.py",
        description="Quarantined Google Drive exchange bridge for Gemini Web / Argon.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="MK7-scan and atomically publish task bundle to Drive inbox")
    _add_common_args(p_pack)
    p_pack.add_argument("task_id", help="Task identifier (directory name under inbox/)")
    p_pack.add_argument("files", nargs="+", help="Context files to include in bundle")
    p_pack.add_argument("--worktree", default="", help="Source git worktree (defaults to --repo-root)")
    p_pack.add_argument("--brief", default="", help="Path to markdown brief file")
    p_pack.add_argument("--prompt-text", default=None, help="Inline prompt text (alternative to --brief)")
    p_pack.add_argument(
        "--mode",
        choices=("review", "audit", "ideas", "patch"),
        default="review",
        help="Prompt framing mode",
    )
    p_pack.add_argument("--attempt-id", default="", help="Explicit attempt_id (auto-generated if omitted)")
    p_pack.add_argument("--correlation-id", default="", help="Explicit correlation_id")
    p_pack.add_argument("--authority-epoch", type=int, default=1, help="Authority epoch bound into MANIFEST")
    p_pack.add_argument(
        "--trust",
        action="append",
        default=[],
        help="SHA-pinned false positive: '<rel_path>=<64-hex-sha256>' (repeatable)",
    )
    p_pack.add_argument("--trust-pins-file", default="", help="JSON file {rel_path: sha256} for reviewed pins")
    p_pack.add_argument("--max-files", type=int, default=50)
    p_pack.add_argument("--max-file-bytes", type=int, default=512 * 1024)
    p_pack.add_argument("--max-total-bytes", type=int, default=5 * 1024 * 1024)
    p_pack.set_defaults(handler=_cmd_pack)

    p_ingest = sub.add_parser("ingest", help="Verify MANIFEST freshness and copy response into quarantine")
    _add_common_args(p_ingest)
    _add_catalog_args(p_ingest)
    p_ingest.add_argument("task_id", help="Task identifier matching packed MANIFEST.json")
    p_ingest.add_argument(
        "--source",
        default="",
        help="Response file or directory (defaults to <drive-root>/outbox/<task_id>)",
    )
    p_ingest.add_argument(
        "--proposed-json",
        default="",
        help="Optional JSON {posix_rel_path: text} to generate returned.diff in quarantine",
    )
    p_ingest.add_argument("--ledger-db", default="", help="Optional execution_ledger.sqlite3 path")
    p_ingest.set_defaults(handler=_cmd_ingest)

    p_watch = sub.add_parser("watch", help="Watch Drive outbox with sync stabilization and deduplication")
    _add_common_args(p_watch)
    _add_catalog_args(p_watch)
    p_watch.add_argument("--poll-interval", type=float, default=2.0, help="Poll interval in seconds")
    p_watch.add_argument("--once", action="store_true", help="Run a single poll_once() pass and exit")
    p_watch.add_argument(
        "--watch-mode",
        default="semi_auto",
        help="Watcher mode (WP1 allows only 'semi_auto')",
    )
    p_watch.add_argument("--ledger-db", default="", help="Optional execution_ledger.sqlite3 path")
    p_watch.set_defaults(handler=_cmd_watch)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except sqlite3.IntegrityError as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "LEDGER_INTEGRITY_ERROR",
                    "error": f"Duplicate receipt or ledger constraint violation: {exc}",
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1
    except (
        ExchangeError,
        RedactionBridgeError,
        BoundaryViolationError,
        CatalogLoadError,
        CatalogConflictError,
        LedgerError,
        ValueError,
        KeyError,
        FileNotFoundError,
    ) as exc:
        err_code = getattr(exc, "code", type(exc).__name__)
        print(
            json.dumps({"ok": False, "error_code": err_code, "error": str(exc)}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
