"""3-Contour Deterministic Anomaly Pipeline Filter for Agent Mesh (WP2-6).

Target repo path: agent_mesh/pipeline_anomaly_filter.py

Implements:
- Contour 2 (Post-run / Egress): runs STRICTLY OUTSIDE SQLite transactions
  (ExecutionLedgerStore) and AcpSessionPool._lock. Routes changed files by
  observed `git diff` / `git status` in worktree (never trusting self-reported
  `files_modified`):
    * *.py -> code_anomaly_gate.py (Schema 2, allow_inline_suppress=False)
      + sdk_reuse_anomaly.py when watched SDK imports/markers change
    * *.json / *.toml / *.yaml / *.yml -> config_anomaly.py
    * *.sql -> sql_anomaly.py
    * CLI trace -> agent_run_anomaly.py
- Exit code mapping (0 / 2 / 3 / 4 / 5) -> AttemptObservation (outcome_classifier.py)
  with exit codes 4 and 5 mapped strictly to verifier_verdict="INCOMPLETE".
- Calibration of SIGNATURE_CHANGED (CA1201): downgraded from hard BLOCK to WARN
  (review_required=True); only hard structural/safety anomalies block.
- Level-3 Egress Shaping: silent-green 1-line summary when PASS, and atomic
  spill to `stored_as_artifact` with SHA-256 when output exceeds max_inline_bytes (8192).
- Contour 3 (Async R1): `runtime_anomaly.py` triggered ONLY when added/modified
  diff lines match LAUNCH_RE (excluding read-only git commands via _readonly_git_lines),
  executed in a dedicated ThreadPoolExecutor with stdin=subprocess.DEVNULL and
  fail-closed validation forbidding watched_paths/shared_state_paths inside
  worktree, repo_root, or ExecutionLedgerStore.state_dir.
"""

from __future__ import annotations

from agent_mesh.safe_git import git_command, git_env

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .contracts.execution_contracts import (
    AuthorityMode,
    CleanupState,
    EvidenceReceipt,
    sha256_canonical,
    utc_now_iso,
)
from .contracts.outcome_classifier import (
    AttemptObservation,
    FailureClass,
    classify_attempt_outcome,
)
from .governance_constants import (
    HARD_BLOCK_CODE_ANOMALIES as HARD_BLOCK_CODE_ANOMALIES,
    LAUNCH_RE as LAUNCH_RE,
    POLICY_VIOLATION_TYPES as POLICY_VIOLATION_TYPES,
    R1BoundaryViolationError as R1BoundaryViolationError,
    SDK_WATCHED_MODULES as SDK_WATCHED_MODULES,
    _READONLY_GIT_CMD_RE as _READONLY_GIT_CMD_RE,
    _readonly_git_lines as _readonly_git_lines,
    _strip_win_prefix as _strip_win_prefix,
    extract_added_diff_lines as extract_added_diff_lines,
    should_trigger_r1 as should_trigger_r1,
    validate_r1_temp_paths as validate_r1_temp_paths,
)

logger = logging.getLogger(__name__)

DEFAULT_MAX_INLINE_BYTES: int = 8192
DEFAULT_GATE_BUDGET_S: float = 20.0
DEFAULT_R1_TIMEOUT_S: float = 60.0

_SDK_IMPORT_RE = re.compile(
    r"(?:^|\n)\s*(?:from|import)\s+(?:agents|claude_agent_sdk|openai_codex)\b|#\s*sdk-block:"
)

_DROP_SUBPROCESS_ENV: frozenset[str] = frozenset(
    {
        "ROUTER_V6_GATEWAY_TOKEN",
        "ROUTER_V6_DELEGATION_DEPTH",
        "OPENAI_API_KEY",
        "XAI_API_KEY",
        "GEMINI_API_KEY",
        "ANTHROPIC_API_KEY",
    }
)

_CONFIG_SUFFIXES: frozenset[str] = frozenset({".json", ".toml", ".yaml", ".yml"})


@dataclass(frozen=True, slots=True)
class GateSubprocessResult:
    """Normalized subprocess output from a deterministic anomaly gate."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


GateCommandRunner = Callable[[Sequence[str], Path | None, float], GateSubprocessResult]


def _default_command_runner(
    argv: Sequence[str],
    cwd: Path | None,
    timeout_s: float,
    *, git: bool = False,
) -> GateSubprocessResult:
    """Run a gate CLI strictly with stdin=DEVNULL and sanitized environment."""
    clean_env = {
        k: v for k, v in os.environ.items() if k not in _DROP_SUBPROCESS_ENV
    }
    clean_env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        completed = subprocess.run(
            list(argv),
            cwd=str(cwd) if cwd is not None else None,
            env=git_env() if git else clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.5, float(timeout_s)),
            check=False,
        )
        return GateSubprocessResult(
            exit_code=int(completed.returncode),
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else str(exc.stdout or "")
        )
        err = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else str(exc.stderr or "")
        )
        return GateSubprocessResult(
            exit_code=4,
            stdout=out,
            stderr=err or f"Gate timed out after {timeout_s}s",
            timed_out=True,
        )
    except OSError as exc:
        return GateSubprocessResult(
            exit_code=4,
            stdout="",
            stderr=f"{type(exc).__name__}: {exc}",
            timed_out=False,
        )


def map_gate_exit_code_to_observation(
    *,
    exit_code: int,
    policy_denied: bool = False,
    cleanup_state: str = CleanupState.NOT_APPLICABLE.value,
    stop_confirmed: bool = True,
    complete_tree: bool = True,
    require_cleanup_proof: bool = False,
    raw_exit_code: int | None = 0,
) -> tuple[AttemptObservation, FailureClass, bool]:
    """Map gate exit code (0 / 2 / 3 / 4 / 5) to AttemptObservation & classify_attempt_outcome.

    Invariant (Spec 01 §Б.1):
    - 0 -> verifier_verdict="PASS"
    - 2, 3 -> verifier_verdict="FAIL" (with policy_denied=True when policy/secret violated)
    - 4, 5 -> verifier_verdict="INCOMPLETE" + missing_evidence_fields (never PASS, never FAIL)
    """
    if exit_code == 0:
        verdict: str | None = "PASS"
        missing: tuple[str, ...] = ()
    elif exit_code in (2, 3):
        verdict = "FAIL"
        missing = ()
    elif exit_code in (4, 5):
        verdict = "INCOMPLETE"
        missing = (f"anomaly_gate_exit_{exit_code}",)
    else:
        verdict = "INCOMPLETE"
        missing = (f"anomaly_gate_unexpected_exit_{exit_code}",)

    obs = AttemptObservation(
        policy_denied=bool(policy_denied),
        stale_epoch=False,
        transport_error=False,
        cancel_requested=False,
        stop_confirmed=stop_confirmed,
        complete_tree=complete_tree,
        cleanup_state=cleanup_state,
        require_cleanup_proof=require_cleanup_proof,
        require_independent_verifier=True,
        verifier_verdict=verdict,
        missing_evidence_fields=missing,
        raw_exit_code=raw_exit_code,
    )
    failure_class, can_accept = classify_attempt_outcome(obs)
    return obs, failure_class, can_accept


@dataclass(frozen=True, slots=True)
class GateCheckDetail:
    """Result of running one gate against a single file or trace."""

    gate: str
    target: str
    raw_exit_code: int
    effective_exit_code: int
    verdict: Literal["PASS", "FAIL", "INCOMPLETE"]
    policy_denied: bool = False
    review_required: bool = False
    blocking_findings: tuple[dict[str, Any], ...] = ()
    warnings: tuple[dict[str, Any], ...] = ()
    reasons: tuple[str, ...] = ()
    ref_sha: str | None = None
    target_sha: str | None = None
    complete: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "target": self.target,
            "raw_exit_code": self.raw_exit_code,
            "effective_exit_code": self.effective_exit_code,
            "verdict": self.verdict,
            "policy_denied": self.policy_denied,
            "review_required": self.review_required,
            "blocking_findings": list(self.blocking_findings),
            "warnings": list(self.warnings),
            "reasons": list(self.reasons),
            "ref_sha": self.ref_sha,
            "target_sha": self.target_sha,
            "complete": self.complete,
        }


@dataclass(frozen=True, slots=True)
class EgressFilterReport:
    """Aggregated Contour-2 post-run egress filter verdict + Level-3 shaped output."""

    mode: AuthorityMode
    verdict: Literal["PASS", "FAIL", "INCOMPLETE"]
    effective_exit_code: int
    failure_class: FailureClass
    can_accept: bool
    policy_denied: bool
    review_required: bool
    allow_inline_suppress: bool
    changed_files: tuple[str, ...]
    checks: tuple[GateCheckDetail, ...]
    reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    r1_triggered: bool
    r1_job_id: str | None = None
    egress_summary: str = ""
    artifact_ref: dict[str, Any] | None = None
    verifier_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "verdict": self.verdict,
            "effective_exit_code": self.effective_exit_code,
            "failure_class": self.failure_class.value,
            "can_accept": self.can_accept,
            "policy_denied": self.policy_denied,
            "review_required": self.review_required,
            "allow_inline_suppress": self.allow_inline_suppress,
            "changed_files": list(self.changed_files),
            "checks": [c.to_dict() for c in self.checks],
            "reasons": list(self.reasons),
            "warnings": list(self.warnings),
            "r1_triggered": self.r1_triggered,
            "r1_job_id": self.r1_job_id,
            "egress_summary": self.egress_summary,
            "artifact_ref": self.artifact_ref,
            "verifier_digest": self.verifier_digest,
        }


def shape_egress_output(
    *,
    report_payload: Mapping[str, Any],
    verdict: Literal["PASS", "FAIL", "INCOMPLETE"],
    warnings_count: int,
    reasons: Sequence[str],
    receipt_hint: str,
    max_inline_bytes: int = DEFAULT_MAX_INLINE_BYTES,
    artifact_dir: Path | None = None,
) -> tuple[str | dict[str, Any], dict[str, Any] | None]:
    """Level-3 Token Economy Egress Shaping (Spec 02 §4 Уровень 3).

    - Silent green: when verdict == 'PASS' and warnings_count == 0, returns a single
      ~20-token status line (`gates: PASS, receipt: <id>`).
    - Otherwise (or when serialized payload > max_inline_bytes): spills full report
      atomically to `stored_as_artifact` with SHA-256 and returns a compact summary.
    """
    raw_bytes = json.dumps(
        dict(report_payload),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()

    if verdict == "PASS" and warnings_count == 0 and len(raw_bytes) <= max_inline_bytes:
        return f"gates: PASS, receipt: {receipt_hint}", None

    artifact_meta: dict[str, Any] | None = None
    if artifact_dir is not None and (
        len(raw_bytes) > max_inline_bytes or verdict != "PASS" or warnings_count > 0
    ):
        artifact_dir.mkdir(parents=True, exist_ok=True)
        art_id = f"art_{secrets.token_hex(8)}"
        target_file = artifact_dir / f"{art_id}.json"
        fd, tmp_name = tempfile.mkstemp(prefix=".egress-", dir=str(artifact_dir))
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw_bytes)
            os.replace(tmp_name, target_file)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        artifact_meta = {
            "id": art_id,
            "sha256": digest,
            "bytes": len(raw_bytes),
            "path": str(target_file),
            "top_level_keys": sorted(report_payload.keys()),
        }

    top_reasons = list(reasons[:5])
    if artifact_meta is not None:
        envelope: dict[str, Any] = {
            "status": "stored_as_artifact",
            "verdict": verdict,
            "warnings": warnings_count,
            "top_reasons": top_reasons,
            "artifact": artifact_meta,
        }
        summary = (
            f"gates: {verdict} (warnings={warnings_count}, artifact={artifact_meta['id']}, "
            f"sha256={digest[:12]})"
        )
        return summary, envelope

    summary_inline = (
        f"gates: {verdict} (warnings={warnings_count}): "
        + ("; ".join(top_reasons) if top_reasons else "details attached")
    )
    return summary_inline, None


class PostRunEgressFilter:
    """Contour-2 post-run anomaly filter (strictly outside DB tx & pool locks)."""

    def __init__(
        self,
        *,
        scripts_dir: str | Path,
        mode: AuthorityMode | str = AuthorityMode.SHADOW,
        allow_inline_suppress: bool = False,
        max_inline_bytes: int = DEFAULT_MAX_INLINE_BYTES,
        gate_budget_s: float = DEFAULT_GATE_BUDGET_S,
        artifact_dir: str | Path | None = None,
        command_runner: GateCommandRunner | None = None,
        lock_assertions: Sequence[Callable[[], bool]] = (),
        python_executable: str | None = None,
    ) -> None:
        if allow_inline_suppress:
            raise ValueError(
                "allow_inline_suppress=True is forbidden on the bus egress pipeline"
            )
        self.scripts_dir = Path(scripts_dir).expanduser().resolve()
        self.mode = (
            mode if isinstance(mode, AuthorityMode) else AuthorityMode(str(mode).lower())
        )
        self.allow_inline_suppress = False
        self.max_inline_bytes = max(256, int(max_inline_bytes))
        self.gate_budget_s = float(gate_budget_s)
        self.artifact_dir = (
            Path(artifact_dir).expanduser().resolve() if artifact_dir is not None else None
        )
        self._run_cmd: GateCommandRunner = command_runner or _default_command_runner
        self._lock_assertions = tuple(lock_assertions)
        self._python = python_executable or sys.executable

    def _resolve_gate_script(self, name: str) -> Path:
        candidates = (
            self.scripts_dir / name,
            self.scripts_dir / "router_shared" / name,
            self.scripts_dir.parent / name,
            self.scripts_dir.parent / "router_shared" / name,
        )
        for cand in candidates:
            if cand.is_file():
                return cand
        return self.scripts_dir / name

    def _assert_no_locks_held(self) -> None:
        for is_locked in self._lock_assertions:
            if is_locked():
                raise RuntimeError(
                    "ISOLATION_VIOLATION: PostRunEgressFilter must run strictly outside "
                    "ExecutionLedgerStore transactions and AcpSessionPool._lock"
                )

    def _discover_git_changes(
        self,
        worktree: Path,
        staging_dir: Path,
        *,
        changed_files_scope: Sequence[str] | None = None,
    ) -> tuple[list[tuple[str, Path, Path]], str, list[str]]:
        """Discover modified/added files from actual git state (not agent self-report).

        Returns:
            - list of (rel_posix_path, ref_file_path, target_file_path)
            - unified diff text
            - list of discovery errors (non-empty -> INCOMPLETE)
        """
        scope_set: set[str] | None = None
        if changed_files_scope is not None:
            scope_set = {
                str(p).replace("\\", "/").lstrip("./")
                for p in changed_files_scope
                if str(p).strip() and str(p).strip() != "<HEAD>"
            }
            if not scope_set:
                return [], "", []

        def run(*args: str) -> GateSubprocessResult:
            try:
                argv = git_command(worktree, args[0], *args[1:])
            except (OSError, RuntimeError, ValueError):
                return GateSubprocessResult(4, "", "Git trust check failed", False)
            budget = min(10.0, self.gate_budget_s)
            if self._run_cmd is _default_command_runner:
                return _default_command_runner(argv, worktree, budget, git=True)
            return self._run_cmd(argv, worktree, budget)

        status_res = run("status", "--porcelain", "-z", "-uall")
        if status_res.exit_code != 0:
            return [], "", [f"git status failed (exit={status_res.exit_code}): {status_res.stderr}"]

        diff_res = run("diff", "--no-color")
        if diff_res.exit_code != 0:
            return [], "", ["git diff failed"]
        diff_text = diff_res.stdout

        entries = [item for item in status_res.stdout.split("\x00") if item]
        pairs: list[tuple[str, Path, Path]] = []
        errors: list[str] = []
        idx = 0
        while idx < len(entries):
            entry = entries[idx]
            idx += 1
            if len(entry) < 4:
                continue
            xy = entry[:2]
            rel = entry[3:].replace("\\", "/")
            if "R" in xy or "C" in xy:
                # Porcelain -z emits original path as the next NUL token.
                if idx < len(entries):
                    idx += 1
            if "D" in xy:
                continue
            rel_norm = rel.lstrip("./")
            if scope_set is not None and rel_norm not in scope_set:
                continue
            target_path = (worktree / rel).resolve()
            if not target_path.is_relative_to(worktree.resolve()) or not target_path.is_file():
                continue

            if Path(rel).is_absolute() or ".." in Path(rel).parts or Path(rel).drive:
                errors.append("Invalid git path")
                continue
            ref_path = staging_dir / "ref" / rel
            ref_path.parent.mkdir(parents=True, exist_ok=True)
            if "?" in xy or "A" in xy:
                empty_ref = ""
                suffix = target_path.suffix.lower()
                if suffix in {".json", ".yaml", ".yml"}:
                    try:
                        raw_txt = target_path.read_text(encoding="utf-8", errors="replace")
                        if suffix == ".json":
                            parsed = json.loads(raw_txt)
                        else:
                            import yaml

                            parsed = yaml.safe_load(raw_txt)
                        if isinstance(parsed, dict):
                            empty_ref = "{}"
                        elif isinstance(parsed, list):
                            empty_ref = "[]"
                    except Exception:
                        empty_ref = "{}"
                ref_path.write_text(empty_ref, encoding="utf-8")
            else:
                show_res = run("show", f"HEAD:{rel}")
                if show_res.exit_code == 0:
                    ref_path.write_text(show_res.stdout, encoding="utf-8")
                else:
                    errors.append("git show failed")
                    continue

            pairs.append((rel, ref_path, target_path))

        return pairs, diff_text, errors

    def _run_code_gate(
        self,
        rel_path: str,
        ref_path: Path,
        target_path: Path,
    ) -> GateCheckDetail:
        gate_script = self._resolve_gate_script("code_anomaly_gate.py")
        canon_script = self._resolve_gate_script("code_anomaly.py")
        argv = [
            self._python,
            str(gate_script),
            "--ref",
            str(ref_path),
            "--target",
            str(target_path),
            "--canon",
            str(canon_script),
            "--tools-dir",
            str(gate_script.parent),
            "--fail-severity",
            "HIGH",
            "--budget",
            str(self.gate_budget_s),
            "--json",
        ]
        res = self._run_cmd(argv, target_path.parent, self.gate_budget_s + 2.0)

        if res.exit_code == 2 and not res.stdout.strip() and "can't open file" in (res.stderr or ""):
            return GateCheckDetail(
                gate="code_anomaly_gate",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: {res.stderr.strip() or 'gate script missing'}",),
                complete=False,
            )

        payload: dict[str, Any] = {}
        if res.stdout.strip():
            try:
                parsed = json.loads(res.stdout)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}

        ref_sha = str(payload.get("ref_sha") or "") or None
        target_sha = str(payload.get("target_sha") or "") or None
        raw_findings = payload.get("findings")
        findings_list: list[dict[str, Any]] = (
            [f for f in raw_findings if isinstance(f, dict)]
            if isinstance(raw_findings, list)
            else []
        )

        if res.exit_code in (4, 5) or res.timed_out:
            reason = str(payload.get("error") or res.stderr or f"code_anomaly_gate exit {res.exit_code}")
            return GateCheckDetail(
                gate="code_anomaly_gate",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=res.exit_code if res.exit_code in (4, 5) else 4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: {reason}",),
                ref_sha=ref_sha,
                target_sha=target_sha,
                complete=False,
            )

        if res.exit_code == 3:
            reason = str(payload.get("error") or res.stderr or "SYNTAX_ERROR / ENCODING_CORRUPTED")
            return GateCheckDetail(
                gate="code_anomaly_gate",
                target=rel_path,
                raw_exit_code=3,
                effective_exit_code=3,
                verdict="FAIL",
                blocking_findings=tuple(findings_list),
                reasons=(f"{rel_path}: {reason}",),
                ref_sha=ref_sha,
                target_sha=target_sha,
                complete=True,
            )

        # Calibrate findings: enforce allow_inline_suppress=False and keep only
        # HARD_BLOCK_CODE_ANOMALIES as blocking; downgrade SIGNATURE_CHANGED to WARN.
        hard_blocking: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []
        for fd in findings_list:
            atype = str(fd.get("anomaly_type") or fd.get("type") or "").upper()
            suppression = str(fd.get("suppression_reason") or "").lower()
            if suppression == "inline":
                # Inline suppress is strictly disabled on the pipeline.
                fd = {**fd, "suppression_reason": None, "inline_suppress_rejected": True}
            if atype in HARD_BLOCK_CODE_ANOMALIES:
                hard_blocking.append(fd)
            elif atype == "SIGNATURE_CHANGED" or res.exit_code == 2:
                warnings.append({**fd, "calibrated_severity": "WARN"})

        if res.exit_code not in (0, 2) and not hard_blocking:
            return GateCheckDetail(
                gate="code_anomaly_gate",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: unexpected code_anomaly_gate exit {res.exit_code}",),
                ref_sha=ref_sha,
                target_sha=target_sha,
                complete=False,
            )

        if hard_blocking:
            reasons = tuple(
                f"{rel_path}:{fd.get('line', 0)}: "
                f"{fd.get('anomaly_type') or fd.get('rule_id')}: "
                f"{fd.get('message') or fd.get('details', '')}"
                for fd in hard_blocking
            )
            return GateCheckDetail(
                gate="code_anomaly_gate",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=2,
                verdict="FAIL",
                review_required=bool(warnings),
                blocking_findings=tuple(hard_blocking),
                warnings=tuple(warnings),
                reasons=reasons,
                ref_sha=ref_sha,
                target_sha=target_sha,
                complete=True,
            )

        warn_reasons = tuple(
            f"WARN {rel_path}:{fd.get('line', 0)}: "
            f"{fd.get('anomaly_type') or fd.get('rule_id')}: "
            f"{fd.get('message') or fd.get('details', '')}"
            for fd in warnings
        )
        return GateCheckDetail(
            gate="code_anomaly_gate",
            target=rel_path,
            raw_exit_code=res.exit_code,
            effective_exit_code=0,
            verdict="PASS",
            review_required=bool(warnings),
            warnings=tuple(warnings),
            reasons=warn_reasons,
            ref_sha=ref_sha,
            target_sha=target_sha,
            complete=True,
        )

    def _run_sdk_reuse_gate(self, rel_path: str, target_path: Path) -> GateCheckDetail:
        sdk_script = self._resolve_gate_script("sdk_reuse_anomaly.py")
        argv = [
            self._python,
            str(sdk_script),
            "check",
            str(target_path),
            "--json",
        ]
        res = self._run_cmd(argv, target_path.parent, self.gate_budget_s)
        payload: dict[str, Any] = {}
        if res.stdout.strip():
            try:
                parsed = json.loads(res.stdout)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}

        if res.exit_code in (4, 5) or res.timed_out:
            err = str(payload.get("error") or res.stderr or f"sdk_reuse_anomaly exit {res.exit_code}")
            return GateCheckDetail(
                gate="sdk_reuse_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: {err}",),
                complete=False,
            )

        findings = [
            f for f in payload.get("findings", []) if isinstance(f, dict)
        ]
        blocking = [f for f in findings if f.get("severity") == "blocking"]
        warnings = [f for f in findings if f.get("severity") == "warning"]
        if res.exit_code == 2 or blocking:
            reasons = tuple(
                f"{rel_path}:{f.get('line', 0)}: {f.get('code')}: {f.get('detail')}"
                for f in (blocking or findings)
            )
            return GateCheckDetail(
                gate="sdk_reuse_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=2,
                verdict="FAIL",
                blocking_findings=tuple(blocking or findings),
                warnings=tuple(warnings),
                reasons=reasons,
                complete=True,
            )

        if res.exit_code != 0:
            return GateCheckDetail(
                gate="sdk_reuse_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: unexpected sdk_reuse_anomaly exit {res.exit_code}",),
                complete=False,
            )

        return GateCheckDetail(
            gate="sdk_reuse_anomaly",
            target=rel_path,
            raw_exit_code=0,
            effective_exit_code=0,
            verdict="PASS",
            review_required=bool(warnings),
            warnings=tuple(warnings),
            complete=True,
        )

    def _run_config_gate(
        self,
        rel_path: str,
        ref_path: Path,
        target_path: Path,
    ) -> GateCheckDetail:
        cfg_script = self._resolve_gate_script("config_anomaly.py")
        argv = [
            self._python,
            str(cfg_script),
            str(ref_path),
            str(target_path),
            "--json",
        ]
        res = self._run_cmd(argv, target_path.parent, self.gate_budget_s)
        payload: dict[str, Any] = {}
        if res.stdout.strip():
            try:
                parsed = json.loads(res.stdout)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}

        if res.exit_code in (4, 5) or res.timed_out:
            return GateCheckDetail(
                gate="config_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: config_anomaly infrastructure/policy error ({res.exit_code})",),
                complete=False,
            )

        anomalies = [a for a in payload.get("anomalies", []) if isinstance(a, dict)]
        policy_hit = any(
            str(a.get("anomaly_type") or "") in POLICY_VIOLATION_TYPES for a in anomalies
        )
        if res.exit_code in (2, 3):
            reasons = tuple(
                f"{rel_path}:{a.get('symbol_name', '')}: {a.get('anomaly_type')}: {a.get('details')}"
                for a in anomalies
            ) or (f"{rel_path}: config_anomaly exit {res.exit_code}",)
            return GateCheckDetail(
                gate="config_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=res.exit_code,
                verdict="FAIL",
                policy_denied=policy_hit,
                blocking_findings=tuple(anomalies),
                reasons=reasons,
                complete=True,
            )

        if res.exit_code != 0:
            return GateCheckDetail(
                gate="config_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: unexpected config_anomaly exit {res.exit_code}",),
                complete=False,
            )

        return GateCheckDetail(
            gate="config_anomaly",
            target=rel_path,
            raw_exit_code=0,
            effective_exit_code=0,
            verdict="PASS",
            complete=True,
        )

    def _run_sql_gate(
        self,
        rel_path: str,
        ref_path: Path,
        target_path: Path,
    ) -> GateCheckDetail:
        sql_script = self._resolve_gate_script("sql_anomaly.py")
        argv = [
            self._python,
            str(sql_script),
            str(ref_path),
            str(target_path),
            "--dialect",
            "sqlite",
            "--no-color",
        ]
        res = self._run_cmd(argv, target_path.parent, self.gate_budget_s)
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        policy_hit = any(
            token in line for line in lines for token in ("DESTRUCTIVE_DDL", "MISSING_WHERE")
        )

        if res.exit_code in (4, 5) or res.timed_out:
            return GateCheckDetail(
                gate="sql_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=tuple(f"{rel_path}: {ln}" for ln in lines)
                or (f"{rel_path}: sql_anomaly exit {res.exit_code}",),
                complete=False,
            )

        if res.exit_code in (2, 3):
            return GateCheckDetail(
                gate="sql_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=res.exit_code,
                verdict="FAIL",
                policy_denied=policy_hit,
                reasons=tuple(f"{rel_path}: {ln}" for ln in lines)
                or (f"{rel_path}: sql_anomaly exit {res.exit_code}",),
                complete=True,
            )

        if res.exit_code != 0:
            return GateCheckDetail(
                gate="sql_anomaly",
                target=rel_path,
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"{rel_path}: unexpected sql_anomaly exit {res.exit_code}",),
                complete=False,
            )

        return GateCheckDetail(
            gate="sql_anomaly",
            target=rel_path,
            raw_exit_code=0,
            effective_exit_code=0,
            verdict="PASS",
            complete=True,
        )

    def _run_agent_run_gate(
        self,
        *,
        trace_file: Path,
        agent: str,
        read_only: bool,
        workspace_root: Path | None,
    ) -> GateCheckDetail:
        run_script = self._resolve_gate_script("agent_run_anomaly.py")
        argv = [
            self._python,
            str(run_script),
            str(trace_file),
            "--agent",
            agent,
            "--output",
            "json",
            "--no-require-verification",
            "--no-require-structured",
        ]
        if not read_only:
            argv.append("--not-read-only")
        if workspace_root is not None:
            argv.extend(["--workspace-root", str(workspace_root)])

        res = self._run_cmd(argv, workspace_root, self.gate_budget_s)
        payload: dict[str, Any] = {}
        if res.stdout.strip():
            try:
                parsed = json.loads(res.stdout)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}

        if res.exit_code in (4, 5) or res.timed_out:
            err = str(payload.get("error") or res.stderr or f"agent_run_anomaly exit {res.exit_code}")
            return GateCheckDetail(
                gate="agent_run_anomaly",
                target="cli_trace",
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"cli_trace: {err}",),
                complete=False,
            )

        findings = [f for f in payload.get("findings", []) if isinstance(f, dict)]
        policy_hit = any(
            str(f.get("type") or "") in POLICY_VIOLATION_TYPES for f in findings
        )
        if res.exit_code in (2, 3):
            reasons = tuple(
                f"cli_trace: {f.get('type')}: {f.get('message')}" for f in findings
            ) or (str(payload.get("reason") or f"agent_run_anomaly exit {res.exit_code}"),)
            return GateCheckDetail(
                gate="agent_run_anomaly",
                target="cli_trace",
                raw_exit_code=res.exit_code,
                effective_exit_code=res.exit_code,
                verdict="FAIL",
                policy_denied=policy_hit,
                blocking_findings=tuple(findings),
                reasons=reasons,
                complete=True,
            )

        if res.exit_code != 0:
            return GateCheckDetail(
                gate="agent_run_anomaly",
                target="cli_trace",
                raw_exit_code=res.exit_code,
                effective_exit_code=4,
                verdict="INCOMPLETE",
                reasons=(f"cli_trace: unexpected agent_run_anomaly exit {res.exit_code}",),
                complete=False,
            )

        return GateCheckDetail(
            gate="agent_run_anomaly",
            target="cli_trace",
            raw_exit_code=0,
            effective_exit_code=0,
            verdict="PASS",
            complete=True,
        )

    def evaluate(
        self,
        *,
        worktree_path: str | Path | None = None,
        trace_text: str | None = None,
        agent: str = "auto",
        read_only: bool = True,
        receipt_hint: str = "pending",
        max_inline_bytes: int | None = None,
        changed_files_scope: Sequence[str] | None = None,
    ) -> EgressFilterReport:
        """Execute Contour-2 checks outside DB transactions and pool locks."""
        self._assert_no_locks_held()

        checks: list[GateCheckDetail] = []
        changed_files: list[str] = []
        diff_text = ""

        staging_dir = Path(tempfile.mkdtemp(prefix="egress-anomaly-"))
        try:
            wt_resolved: Path | None = None
            if worktree_path is not None and str(worktree_path).strip():
                candidate_wt = Path(worktree_path).expanduser().resolve()
                if candidate_wt.is_dir():
                    wt_resolved = candidate_wt
                    pairs, diff_text, git_errors = self._discover_git_changes(
                        wt_resolved, staging_dir, changed_files_scope=changed_files_scope
                    )
                    if git_errors:
                        checks.append(
                            GateCheckDetail(
                                gate="git_diff_discovery",
                                target=str(wt_resolved),
                                raw_exit_code=4,
                                effective_exit_code=4,
                                verdict="INCOMPLETE",
                                reasons=tuple(git_errors),
                                complete=False,
                            )
                        )
                    for rel_path, ref_path, target_path in pairs:
                        changed_files.append(rel_path)
                        suffix = target_path.suffix.lower()
                        if suffix == ".py":
                            checks.append(
                                self._run_code_gate(rel_path, ref_path, target_path)
                            )
                            try:
                                target_src = target_path.read_text(
                                    encoding="utf-8", errors="replace"
                                )
                            except OSError:
                                target_src = ""
                            if _SDK_IMPORT_RE.search(target_src):
                                checks.append(
                                    self._run_sdk_reuse_gate(rel_path, target_path)
                                )
                        elif suffix in _CONFIG_SUFFIXES:
                            checks.append(
                                self._run_config_gate(rel_path, ref_path, target_path)
                            )
                        elif suffix == ".sql":
                            checks.append(
                                self._run_sql_gate(rel_path, ref_path, target_path)
                            )

            if trace_text is not None and trace_text.strip():
                trace_file = staging_dir / "agent_trace.ndjson"
                trace_file.write_text(trace_text, encoding="utf-8")
                checks.append(
                    self._run_agent_run_gate(
                        trace_file=trace_file,
                        agent=agent,
                        read_only=read_only,
                        workspace_root=wt_resolved,
                    )
                )
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

        # Aggregate verdicts: FAIL > INCOMPLETE > PASS
        any_fail = any(c.verdict == "FAIL" for c in checks)
        any_incomplete = any(c.verdict == "INCOMPLETE" for c in checks)
        policy_denied = any(c.policy_denied for c in checks)
        review_required = any(c.review_required for c in checks)

        if any_fail:
            overall_verdict: Literal["PASS", "FAIL", "INCOMPLETE"] = "FAIL"
            eff_exit = max((c.effective_exit_code for c in checks if c.verdict == "FAIL"), default=2)
        elif any_incomplete:
            overall_verdict = "INCOMPLETE"
            eff_exit = max(
                (c.effective_exit_code for c in checks if c.verdict == "INCOMPLETE"),
                default=4,
            )
        else:
            overall_verdict = "PASS"
            eff_exit = 0

        _, failure_class, can_accept = map_gate_exit_code_to_observation(
            exit_code=eff_exit,
            policy_denied=policy_denied,
        )

        all_reasons: list[str] = []
        all_warnings: list[str] = []
        for chk in checks:
            if chk.verdict in {"FAIL", "INCOMPLETE"}:
                all_reasons.extend(chk.reasons)
            all_warnings.extend(
                f"{chk.target}: {w.get('anomaly_type') or w.get('code', 'WARN')}"
                for w in chk.warnings
            )

        py_changed = [p for p in changed_files if p.lower().endswith(".py")]
        r1_triggered = should_trigger_r1(diff_text, py_changed)

        verifier_digest = sha256_canonical(
            {
                "verdict": overall_verdict,
                "effective_exit_code": eff_exit,
                "changed_files": changed_files,
                "checks": [c.to_dict() for c in checks],
            }
        )

        preliminary_payload: dict[str, Any] = {
            "mode": self.mode.value,
            "verdict": overall_verdict,
            "effective_exit_code": eff_exit,
            "failure_class": failure_class.value,
            "policy_denied": policy_denied,
            "review_required": review_required,
            "allow_inline_suppress": False,
            "changed_files": changed_files,
            "reasons": all_reasons,
            "warnings": all_warnings,
            "r1_triggered": r1_triggered,
            "verifier_digest": verifier_digest,
        }
        eff_inline_limit = (
            int(max_inline_bytes) if max_inline_bytes is not None else self.max_inline_bytes
        )
        egress_summary, artifact_ref = shape_egress_output(
            report_payload=preliminary_payload,
            verdict=overall_verdict,
            warnings_count=len(all_warnings),
            reasons=all_reasons or all_warnings,
            receipt_hint=receipt_hint,
            max_inline_bytes=eff_inline_limit,
            artifact_dir=self.artifact_dir,
        )

        return EgressFilterReport(
            mode=self.mode,
            verdict=overall_verdict,
            effective_exit_code=eff_exit,
            failure_class=failure_class,
            can_accept=can_accept,
            policy_denied=policy_denied,
            review_required=review_required,
            allow_inline_suppress=False,
            changed_files=tuple(changed_files),
            checks=tuple(checks),
            reasons=tuple(all_reasons),
            warnings=tuple(all_warnings),
            r1_triggered=r1_triggered,
            egress_summary=(
                egress_summary
                if isinstance(egress_summary, str)
                else json.dumps(egress_summary, ensure_ascii=False)
            ),
            artifact_ref=artifact_ref,
            verifier_digest=verifier_digest,
        )


@dataclass(frozen=True, slots=True)
class AsyncR1Result:
    """Result of an asynchronous Contour-3 runtime_anomaly.py run."""

    job_id: str
    task_id: str
    exit_code: int
    status: Literal["OK", "BLOCKED", "INVALID_RUN", "INFRASTRUCTURE_ERROR"]
    accepted: bool
    findings_count: int
    reasons: tuple[str, ...]
    started_at_utc: str
    finished_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "task_id": self.task_id,
            "exit_code": self.exit_code,
            "status": self.status,
            "accepted": self.accepted,
            "findings_count": self.findings_count,
            "reasons": list(self.reasons),
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": self.finished_at_utc,
        }


class AsyncRuntimeAnomalyRunner:
    """Contour-3 asynchronous R1 gate (runtime_anomaly.py) in a bounded ThreadPoolExecutor."""

    def __init__(
        self,
        *,
        scripts_dir: str | Path,
        allowed_temp_root: str | Path | None = None,
        forbidden_roots: Sequence[str | Path] = (),
        timeout_s: float = DEFAULT_R1_TIMEOUT_S,
        command_runner: GateCommandRunner | None = None,
        python_executable: str | None = None,
    ) -> None:
        self.scripts_dir = Path(scripts_dir).expanduser().resolve()
        self.allowed_temp_root = _strip_win_prefix(
            Path(allowed_temp_root or tempfile.gettempdir()).expanduser().resolve()
        )
        self.forbidden_roots = tuple(
            _strip_win_prefix(Path(r).expanduser().resolve())
            for r in forbidden_roots
            if str(r or "").strip()
        )
        self.timeout_s = float(timeout_s)
        self._run_cmd: GateCommandRunner = command_runner or _default_command_runner
        self._python = python_executable or sys.executable
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="r1-runtime-anomaly",
        )
        self._lock = threading.Lock()
        self._futures: dict[str, Future[AsyncR1Result]] = {}
        self._results: dict[str, AsyncR1Result] = {}
        self._closed = False

    def _resolve_gate_script(self, name: str) -> Path:
        candidates = (
            self.scripts_dir / name,
            self.scripts_dir / "router_shared" / name,
            self.scripts_dir.parent / name,
            self.scripts_dir.parent / "router_shared" / name,
        )
        for cand in candidates:
            if cand.is_file():
                return cand
        return self.scripts_dir / name

    def submit_if_triggered(
        self,
        *,
        task_id: str,
        diff_text: str,
        changed_py_files: Sequence[str],
        reference_root: str | Path,
        candidate_root: str | Path,
        scenario_payload: Mapping[str, Any],
    ) -> str | None:
        """Validate temp paths fail-closed and enqueue R1 job iff LAUNCH_RE matches."""
        if not should_trigger_r1(diff_text, changed_py_files):
            return None

        watched = tuple(str(x) for x in scenario_payload.get("watched_paths", ()))
        shared = tuple(str(x) for x in scenario_payload.get("shared_state_paths", ()))
        if not watched:
            raise R1BoundaryViolationError("R1 scenario must declare non-empty watched_paths")

        ref_res = _strip_win_prefix(Path(reference_root).expanduser().resolve())
        cand_res = _strip_win_prefix(Path(candidate_root).expanduser().resolve())
        all_forbidden = (*self.forbidden_roots, ref_res, cand_res)

        def _expand(patterns: Sequence[str]) -> list[str]:
            expanded: list[str] = []
            for pat in patterns:
                expanded.append(
                    pat.replace("{root}", str(cand_res))
                    .replace("{reference_root}", str(ref_res))
                    .replace("{candidate_root}", str(cand_res))
                )
            return expanded

        validate_r1_temp_paths(
            _expand(watched),
            allowed_temp_root=self.allowed_temp_root,
            forbidden_roots=all_forbidden,
        )
        if shared:
            validate_r1_temp_paths(
                _expand(shared),
                allowed_temp_root=self.allowed_temp_root,
                forbidden_roots=all_forbidden,
            )

        job_id = f"r1_{secrets.token_hex(8)}"
        with self._lock:
            if self._closed:
                raise RuntimeError("AsyncRuntimeAnomalyRunner is shut down")
            fut = self._executor.submit(
                self._execute_r1_job,
                job_id=job_id,
                task_id=task_id,
                reference_root=ref_res,
                candidate_root=cand_res,
                scenario_dict=dict(scenario_payload),
            )
            self._futures[job_id] = fut
        return job_id

    def _execute_r1_job(
        self,
        *,
        job_id: str,
        task_id: str,
        reference_root: Path,
        candidate_root: Path,
        scenario_dict: dict[str, Any],
    ) -> AsyncR1Result:
        started_at = utc_now_iso()
        temp_dir = Path(
            tempfile.mkdtemp(prefix="r1-scenario-", dir=str(self.allowed_temp_root))
        )
        try:
            scenario_path = temp_dir / "scenario.json"
            scenario_path.write_text(
                json.dumps(scenario_dict, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            runtime_script = self._resolve_gate_script("runtime_anomaly.py")
            argv = [
                self._python,
                str(runtime_script),
                str(reference_root),
                str(candidate_root),
                "--scenario",
                str(scenario_path),
                "--json",
            ]
            res = self._run_cmd(argv, temp_dir, self.timeout_s)
            payload: dict[str, Any] = {}
            if res.stdout.strip():
                try:
                    parsed = json.loads(res.stdout)
                    if isinstance(parsed, dict):
                        payload = parsed
                except json.JSONDecodeError:
                    payload = {}

            findings = [f for f in payload.get("findings", []) if isinstance(f, dict)]
            reasons = tuple(
                f"{f.get('type', 'R1')}: {f.get('message', '')}" for f in findings[:10]
            )
            if res.timed_out or res.exit_code == 3:
                status: Literal["OK", "BLOCKED", "INVALID_RUN", "INFRASTRUCTURE_ERROR"] = (
                    "INVALID_RUN"
                )
            elif res.exit_code == 2:
                status = "BLOCKED"
            elif res.exit_code == 0:
                status = "OK"
            else:
                status = "INFRASTRUCTURE_ERROR"

            r1_res = AsyncR1Result(
                job_id=job_id,
                task_id=task_id,
                exit_code=res.exit_code,
                status=status,
                accepted=(res.exit_code == 0),
                findings_count=len(findings),
                reasons=reasons,
                started_at_utc=started_at,
                finished_at_utc=utc_now_iso(),
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

        with self._lock:
            self._results[job_id] = r1_res
        return r1_res

    def get_result(self, job_id: str, *, timeout_s: float | None = None) -> AsyncR1Result | None:
        with self._lock:
            if job_id in self._results:
                return self._results[job_id]
            fut = self._futures.get(job_id)
        if fut is None:
            return None
        if timeout_s is None and not fut.done():
            return None
        return fut.result(timeout=timeout_s)

    def shutdown(self, *, wait: bool = True) -> None:
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=wait)


def verify_egress_artifact_digest(artifact_ref: Mapping[str, Any]) -> bool:
    """Verify SHA-256 digest of a `stored_as_artifact` file on disk."""
    nested = artifact_ref.get("artifact")
    target = nested if isinstance(nested, Mapping) else artifact_ref
    raw_path = target.get("path")
    expected = target.get("sha256")
    if not isinstance(raw_path, str) or not isinstance(expected, str):
        return False
    p = Path(raw_path)
    if not p.is_file():
        return False
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    return actual == expected


def attach_filter_report_to_receipt(
    receipt: EvidenceReceipt,
    report: EgressFilterReport,
) -> EvidenceReceipt:
    """Return a re-sealed EvidenceReceipt enriched with anomaly filter metadata."""
    merged_shadow = dict(receipt.shadow_diff or {})
    merged_shadow["anomaly_filter"] = report.to_dict()
    raw_art = report.artifact_ref
    art_meta = (
        raw_art["artifact"]
        if isinstance(raw_art, Mapping) and isinstance(raw_art.get("artifact"), Mapping)
        else raw_art
    )
    art_digest = (
        str(art_meta["sha256"])
        if isinstance(art_meta, Mapping) and isinstance(art_meta.get("sha256"), str)
        else receipt.artifact_digest
    )
    ver_digest = report.verifier_digest or receipt.verifier_digest
    updated = receipt.model_copy(
        update={
            "artifact_digest": art_digest,
            "verifier_digest": ver_digest,
            "shadow_diff": merged_shadow,
            "receipt_sha256": None,
        }
    )
    # Re-trigger model_validator to compute fresh tamper-evident receipt_sha256.
    return EvidenceReceipt.model_validate(updated.model_dump(exclude={"receipt_sha256"}))
