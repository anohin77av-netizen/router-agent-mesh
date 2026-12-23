"""Verify test evidence against the assigned Git worktree and seal its receipt."""

from __future__ import annotations

from agent_mesh.safe_git import git_command, git_env

import hashlib
import os
import re
import stat
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol

from agent_mesh.contracts.execution_contracts import EvidenceReceipt, sha256_canonical
from agent_mesh.contracts.outcome_classifier import FailureClass

from .persistent_staging import assert_staging_outside_worktree as assert_staging_outside_worktree
from .stateless_adapter import BrokerClient, _normalize_win_path

if TYPE_CHECKING:
    from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter

_Verdict = Literal["PASS", "FAIL", "STALE", "INCOMPLETE"]
_GIT_TIMEOUT_S = 8
_GIT_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class _WorktreeContext(Protocol):
    @property
    def worktree_path(self) -> str | Path | None: ...


@dataclass(frozen=True, slots=True)
class WorktreeVerificationDecision:
    verifier_verdict: _Verdict
    failure_class: FailureClass
    can_accept: bool
    observed_workspace: str
    observed_head: str | None
    observed_candidate_hash: str
    missing_evidence_fields: tuple[str, ...]
    reasons: tuple[str, ...]
    tests_cache_status: str
    check_receipts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "verifier_verdict": self.verifier_verdict,
            "failure_class": self.failure_class.value,
            "can_accept": self.can_accept,
            "observed_workspace": self.observed_workspace,
            "observed_head": self.observed_head,
            "observed_candidate_hash": self.observed_candidate_hash,
            "missing_evidence_fields": list(self.missing_evidence_fields),
            "reasons": list(self.reasons),
            "tests_cache_status": self.tests_cache_status,
            **({"check_receipts": list(self.check_receipts)} if self.check_receipts else {}),
        }


@dataclass(frozen=True, slots=True)
class _WorktreeObservation:
    workspace: str = ""
    head: str | None = None
    candidate_hash: str = ""

    def decide(
        self,
        verdict: _Verdict,
        reason: str = "",
        *,
        cache_status: str = "not_checked",
        missing: tuple[str, ...] = (),
        workspace: str | None = None,
    ) -> WorktreeVerificationDecision:
        if verdict == "PASS":
            failure_class = FailureClass.NONE
        elif verdict == "STALE":
            failure_class = FailureClass.STALE_ARTIFACT
        elif verdict == "INCOMPLETE":
            failure_class = FailureClass.EVIDENCE_INCOMPLETE
        elif reason == "WORKTREE_MISMATCH":
            failure_class = FailureClass.POLICY_DENIED
        else:
            failure_class = FailureClass.VERIFICATION_FAILED
        return WorktreeVerificationDecision(
            verdict, failure_class, verdict == "PASS", self.workspace if workspace is None else workspace,
            self.head, self.candidate_hash, missing, (reason,) if reason else (), cache_status,
        )


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(
        git_command(root, args[0], *args[1:]),
        cwd=root, env=git_env(), check=True, capture_output=True, stdin=subprocess.DEVNULL,
        timeout=_GIT_TIMEOUT_S,
    )
    return result.stdout


def _file_digest(root: Path, relative: bytes) -> bytes:
    path = root / os.fsdecode(relative)
    if path == root or not path.is_relative_to(root) or not path.parent.resolve().is_relative_to(root):
        raise ValueError("Git reported a path outside the worktree")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return b"deleted"
    if stat.S_ISLNK(info.st_mode):
        resolved = _normalize_win_path(path.resolve(strict=False))
        if not resolved.is_relative_to(root):
            raise ValueError("Git reported a symlink pointing outside the worktree")
        return b"symlink:" + hashlib.sha256(os.fsencode(os.readlink(path))).digest()
    if not stat.S_ISREG(info.st_mode) or not path.resolve().is_relative_to(root):
        raise ValueError("Git reported a non-regular or external worktree entry")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or not stat.S_ISREG(opened.st_mode):
            raise ValueError("Worktree entry changed while opening it")
        digest = hashlib.file_digest(stream, "sha256").digest()
        checked = os.fstat(stream.fileno())
        if opened.st_mtime_ns != checked.st_mtime_ns or opened.st_size != checked.st_size:
            raise ValueError("Worktree entry changed while hashing it")
    return b"file:" + digest


def _observe_worktree(root: Path, baseline: str = "HEAD") -> _WorktreeObservation:
    git_root = _normalize_win_path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel").rstrip(b"\r\n")))
    if root != git_root:
        raise ValueError("Workspace must be the root of a Git worktree")
    head = _git(root, "rev-parse", "--verify", "HEAD").strip()
    base = head if baseline == "HEAD" else _git(
        root, "rev-parse", "--verify", "--end-of-options", f"{baseline}^{{commit}}",
    ).strip()
    # No nested Git invocations. Do not silently attest unobserved gitlinks.
    if any(record.startswith(b"160000 ") for record in _git(root, "ls-files", "--stage", "-z").split(b"\0")):
        raise ValueError("Submodules require separate verification")
    # NUL-delimited output preserves raw filenames and --no-renames makes both paths explicit.
    status = _git(
        root, "status", "--porcelain=v1", "--untracked-files=all", "--no-renames", "-z",
    )
    index = _git(
        root, "diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", base.decode("ascii"), "--",
    )
    entries = {entry for entry in status.split(b"\0") if entry}
    # Git status omits assumed-unchanged and skip-worktree entries. Observe their bytes explicitly.
    hidden = _git(root, "ls-files", "-v", "-z")
    entries.update(b"~~ " + entry[2:] for entry in hidden.split(b"\0") if entry[:1] in (b"h", b"S", b"s"))
    digest = hashlib.sha256()
    for value in (head, base, index):
        digest.update(len(value).to_bytes(8, "big") + value)
    for entry in sorted(entries):
        digest.update(len(entry).to_bytes(8, "big") + entry)
        digest.update(_file_digest(root, entry[3:]))
    return _WorktreeObservation(str(root), head.decode("ascii"), digest.hexdigest())


def observe_worktree_candidate(worktree_path: str | Path, baseline: str = "HEAD") -> tuple[str, str]:
    """Read the checked-out HEAD and hash the worktree candidate together."""
    observation = _observe_worktree(_normalize_win_path(worktree_path), baseline)
    if observation.head is None:
        raise ValueError("Worktree observation has no HEAD")
    return observation.head, observation.candidate_hash


def compute_worktree_candidate_hash(worktree_path: str | Path, baseline: str = "HEAD") -> str:
    """Hash Git identity, staged state and observed modified and untracked files."""
    return observe_worktree_candidate(worktree_path, baseline)[1]


def _matching_workspace(root: Path, observed: str) -> bool:
    try:
        return Path(observed).is_absolute() and _normalize_win_path(observed) == root
    except (OSError, RuntimeError, ValueError):
        return False


def _identity_problem(
    observation: _WorktreeObservation,
    root: Path,
    facts: Mapping[str, Any],
    *,
    workspace_key: str = "workspace",
    head_key: str = "head",
    cache_status: str = "not_checked",
) -> WorktreeVerificationDecision | None:
    workspace = facts.get(workspace_key)
    head = facts.get(head_key)
    if isinstance(workspace, str) and workspace and not _matching_workspace(root, workspace):
        return observation.decide("FAIL", "WORKTREE_MISMATCH", cache_status=cache_status, workspace=workspace)
    missing = tuple(
        name for name, present in (
            (workspace_key, isinstance(workspace, str) and bool(workspace)),
            (head_key, isinstance(head, str) and bool(_GIT_OID.fullmatch(head))),
        ) if not present
    )
    if missing:
        return observation.decide("INCOMPLETE", "WORKTREE_IDENTITY_MISSING", cache_status=cache_status, missing=missing)
    if head != observation.head:
        drifted = _WorktreeObservation(observation.workspace, head, observation.candidate_hash)
        return drifted.decide("STALE", "WORKTREE_HEAD_DRIFT", cache_status=cache_status)
    return None


def _missing_passing_test_fields(result: Mapping[str, Any]) -> tuple[str, ...]:
    code, digest = result.get("exit_code"), result.get("junit_sha256")
    return tuple(
        name for name, present in (
            ("passed", result.get("passed") is True),
            ("exit_code", type(code) is int and code == 0),
            ("junit_sha256", isinstance(digest, str) and bool(_SHA256.fullmatch(digest))),
        ) if not present
    )


class WorktreeEvidenceVerifier:
    """Bind broker facts to a locally observed candidate and a test run."""

    def __init__(self, client: BrokerClient) -> None:
        self._client = client

    def verify_with_egress_guard(
        self,
        ctx: _WorktreeContext | str | Path,
        *,
        egress_filter: PostRunEgressFilter,
        expected_head: str | None = None,
        expected_candidate_hash: str | None = None,
        test_params: Mapping[str, Any] | None = None,
        direct_test_result: Mapping[str, Any] | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> WorktreeVerificationDecision:
        """Accept only when verification and egress both pass for the observed candidate."""
        try:
            decision = self.verify(
                ctx, expected_head=expected_head, expected_candidate_hash=expected_candidate_hash,
                test_params=test_params, direct_test_result=direct_test_result, metadata=metadata,
            )
            if decision.verifier_verdict != "PASS" or decision.can_accept is not True:
                if decision.verifier_verdict in ("FAIL", "INCOMPLETE") and decision.can_accept is False:
                    return decision
                return replace(
                    decision, verifier_verdict="FAIL", can_accept=False,
                    failure_class=FailureClass.VERIFICATION_FAILED,
                    reasons=(*decision.reasons, "WORKTREE_VERIFICATION_DENIED"),
                )
        except Exception:
            return _WorktreeObservation().decide("INCOMPLETE", "WORKTREE_VERIFICATION_FAILED")

        try:
            report = egress_filter.evaluate(worktree_path=decision.observed_workspace)
            if report.verdict != "PASS" or report.can_accept is not True or getattr(report, "accepted", True) is not True:
                return replace(
                    decision, verifier_verdict="FAIL" if report.verdict != "INCOMPLETE" else "INCOMPLETE",
                    can_accept=False,
                    failure_class=(
                        FailureClass.EVIDENCE_INCOMPLETE if report.verdict == "INCOMPLETE"
                        else FailureClass.VERIFICATION_FAILED
                    ),
                    reasons=("EGRESS_FILTER_DENIED",),
                )
            after = _observe_worktree(Path(decision.observed_workspace))
        except Exception:
            return replace(
                decision, verifier_verdict="INCOMPLETE", can_accept=False,
                failure_class=FailureClass.EVIDENCE_INCOMPLETE, reasons=("EGRESS_VERIFICATION_FAILED",),
            )
        if after.head != decision.observed_head or after.candidate_hash != decision.observed_candidate_hash:
            return after.decide("FAIL", "EGRESS_CANDIDATE_DRIFT", cache_status=decision.tests_cache_status)
        return decision

    def _probe(
        self, target: str, root: Path, params: Mapping[str, Any], metadata: Mapping[str, Any],
    ) -> tuple[str, Mapping[str, Any]]:
        args: dict[str, Any] = {"target": target, "workspace": str(root)}
        if params:
            args["params"] = dict(params)
        try:
            source = self._client.call_tool("workspace_fact_probe", args, metadata=metadata, max_inline_bytes=None)
            payload = self._client.artifact_payload(source)
        except (RuntimeError, ValueError, OSError):
            return "error", {}
        if not isinstance(payload, Mapping):
            return "invalid", {}
        status, facts = payload.get("status"), payload.get("result")
        return status if isinstance(status, str) else "invalid", facts if isinstance(facts, Mapping) else {}

    def supports_assigned_checks(self) -> bool:
        return callable(getattr(self._client, "run_assigned_check", None))

    def verify_plan(
        self, workspace: str, checks: tuple[tuple[str, str | None], ...], *, metadata: Mapping[str, Any],
    ) -> WorktreeVerificationDecision:
        """Run explicit operator checks after the write. Never use an older passing cache entry."""
        observation = _WorktreeObservation()
        receipts: list[str] = []
        try:
            if not checks or not metadata.get("attempt_id"):
                return observation.decide("INCOMPLETE", "CHECK_PLAN_MISSING")
            root = _normalize_win_path(workspace)
            observation = _observe_worktree(root)
            for path, match in checks:
                if receipts and _observe_worktree(root) != observation:
                    return observation.decide("STALE", "CANDIDATE_HASH_DRIFT")
                target = root / path.partition("::")[0]
                if not target.is_file() or target.resolve(strict=True) != target or not target.is_relative_to(root):
                    return observation.decide("INCOMPLETE", "CHECK_TARGET_CHANGED")
                params = {"path": path, **({"filter": match} if match is not None else {})}
                run = getattr(self._client, "run_assigned_check", None)
                if not callable(run):
                    return observation.decide("INCOMPLETE", "CHECK_BACKEND_UNAVAILABLE")
                result = run(
                    {**params, "workspace": str(root), "output_mode": "compact"},
                    metadata={**metadata, "canonical_id": "code.tests.run"},
                )
                execution = result.get("execution") or {}
                run_id = execution.get("run_id")
                if not isinstance(run_id, str) or not re.fullmatch("[0-9a-f]{32}", run_id):
                    return observation.decide("INCOMPLETE", "CHECK_RUN_UNBOUND")
                decision = self.verify(
                    root, test_params=params, metadata=metadata,
                    expected_head=observation.head, expected_candidate_hash=observation.candidate_hash,
                    required_run_id=run_id, required_junit=result.get("junit_sha256"),
                )
                if not decision.can_accept or decision.verifier_verdict != "PASS":
                    return replace(decision, check_receipts=tuple(receipts))
                if (execution.get("verification") != "passed" or execution.get("complete_tree") is not True
                        or result.get("status") != "success" or _missing_passing_test_fields(result)):
                    return observation.decide("INCOMPLETE", "CHECK_RESULT_UNCONFIRMED")
                receipts.append(sha256_canonical({
                    "attempt": metadata["attempt_id"], "selector": params, "run": run_id,
                    "junit": result["junit_sha256"], "candidate": observation.candidate_hash,
                }))
            return replace(observation.decide("PASS", cache_status="success"), check_receipts=tuple(receipts))
        except Exception:
            return observation.decide("INCOMPLETE", "CHECK_EXECUTION_UNAVAILABLE")

    def verify(
        self,
        ctx: _WorktreeContext | str | Path,
        *,
        expected_head: str | None = None,
        expected_candidate_hash: str | None = None,
        test_params: Mapping[str, Any] | None = None,
        direct_test_result: Mapping[str, Any] | None = None,
        metadata: Mapping[str, Any] | None = None,
        required_run_id: str | None = None,
        required_junit: str | None = None,
    ) -> WorktreeVerificationDecision:
        """Check both probes. Direct results must come from the trusted test runner."""
        workspace = ctx if isinstance(ctx, (str, Path)) else ctx.worktree_path
        if not workspace or not Path(workspace).is_absolute():
            return _WorktreeObservation().decide("INCOMPLETE", "ASSIGNED_WORKTREE_REQUIRED", missing=("workspace",))
        try:
            root = _normalize_win_path(workspace)
            before = _observe_worktree(root)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return _WorktreeObservation(str(workspace)).decide(
                "INCOMPLETE", "WORKTREE_OBSERVATION_FAILED", missing=("head", "candidate_sha256"),
            )
        if expected_head is not None and before.head != expected_head:
            return before.decide("STALE", "WORKTREE_HEAD_DRIFT")

        git_status, git_facts = self._probe("git", root, {}, metadata or {})
        if git_status != "success":
            return before.decide("INCOMPLETE", "GIT_FACTS_UNAVAILABLE", missing=("git_facts",))
        problem = _identity_problem(before, root, git_facts)
        if problem is not None:
            return problem

        params = test_params or {}
        cache_status, test_facts = self._probe("tests", root, params, metadata or {})
        if cache_status in {"success", "unavailable"}:
            problem = _identity_problem(before, root, test_facts, cache_status=cache_status)
            if problem is not None:
                return problem
        try:
            after = _observe_worktree(root)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return before.decide(
                "INCOMPLETE", "WORKTREE_RECHECK_FAILED", cache_status=cache_status, missing=("candidate_sha256",),
            )
        if after.head != before.head:
            return after.decide("STALE", "WORKTREE_HEAD_DRIFT", cache_status=cache_status)
        if after.candidate_hash != before.candidate_hash or (
            expected_candidate_hash is not None and after.candidate_hash != expected_candidate_hash
        ):
            return after.decide("STALE", "CANDIDATE_HASH_DRIFT", cache_status=cache_status)

        scope = f"{params.get('path') or '<all>'}::{params.get('filter') or '<none>'}"
        if (
            cache_status == "unavailable" and test_facts.get("cached") is False
            and direct_test_result is not None
        ):
            direct_identity = {
                "workspace": direct_test_result.get("workspace", after.workspace),
                "head": direct_test_result.get("head", after.head),
            }
            problem = _identity_problem(after, root, direct_identity, cache_status=cache_status)
            if problem is not None:
                return problem
            if direct_test_result.get("candidate_sha256", after.candidate_hash) != after.candidate_hash:
                return after.decide("STALE", "CANDIDATE_HASH_DRIFT", cache_status=cache_status)
            if direct_test_result.get("scope", scope) != scope:
                return after.decide("INCOMPLETE", "TEST_SCOPE_MISMATCH", cache_status=cache_status, missing=("scope",))
            if direct_test_result.get("passed") is False:
                return after.decide("FAIL", "TESTS_FAILED", cache_status=cache_status)
            missing = _missing_passing_test_fields(direct_test_result)
            if "status" in direct_test_result and direct_test_result.get("status") != "success":
                missing += ("status",)
            if missing:
                return after.decide(
                    "INCOMPLETE", "TEST_STATUS_INVALID", cache_status=cache_status, missing=missing,
                )
            return after.decide("PASS", cache_status=cache_status)
        if cache_status != "success" or test_facts.get("cached") is not True:
            return after.decide(
                "INCOMPLETE", "TESTS_CACHE_UNAVAILABLE", cache_status=cache_status, missing=("tests",),
            )
        if test_facts.get("scope") != scope:
            return after.decide("INCOMPLETE", "TEST_SCOPE_MISMATCH", cache_status=cache_status, missing=("scope",))
        if test_facts.get("run_attested") is not True:
            return after.decide(
                "INCOMPLETE", "TEST_RUN_UNATTESTED", cache_status=cache_status, missing=("run_attested",),
            )
        problem = _identity_problem(
            after, root, test_facts, workspace_key="run_workspace", head_key="run_head", cache_status=cache_status,
        )
        if problem is not None:
            return problem
        cached_hash = test_facts.get("run_candidate_sha256")
        if not isinstance(cached_hash, str) or not _SHA256.fullmatch(cached_hash):
            return after.decide(
                "INCOMPLETE", "TEST_CANDIDATE_MISSING", cache_status=cache_status, missing=("run_candidate_sha256",),
            )
        if cached_hash != after.candidate_hash:
            return after.decide("STALE", "CANDIDATE_HASH_DRIFT", cache_status=cache_status)
        if required_run_id is not None and test_facts.get("run_id") != required_run_id:
            return after.decide("INCOMPLETE", "CHECK_RUN_MISMATCH", cache_status=cache_status)
        if required_run_id is not None and required_junit != test_facts.get("junit_sha256"):
            return after.decide("INCOMPLETE", "CHECK_REPORT_MISMATCH", cache_status=cache_status)
        if test_facts.get("passed") is False:
            return after.decide("FAIL", "TESTS_FAILED", cache_status=cache_status)
        missing = _missing_passing_test_fields(test_facts)
        if test_facts.get("status") != "success":
            missing += ("status",)
        if missing:
            return after.decide(
                "INCOMPLETE", "TEST_STATUS_INVALID", cache_status=cache_status, missing=missing,
            )
        return after.decide("PASS", cache_status=cache_status)


def seal_receipt_with_worktree_verification(
    receipt: EvidenceReceipt,
    decision: WorktreeVerificationDecision,
    *,
    artifact_digest: str | None = None,
) -> EvidenceReceipt:
    """Reseal the receipt with the independently observed worktree decision."""
    verification = decision.to_dict()
    data = receipt.model_dump(exclude={"receipt_sha256"})
    data.update(
        shadow_diff={**(receipt.shadow_diff or {}), "worktree_verification": verification},
        candidate_sha256=decision.observed_candidate_hash or None,
        verifier_verdict=decision.verifier_verdict,
        verifier_digest=sha256_canonical(verification),
        artifact_digest=receipt.artifact_digest if artifact_digest is None else artifact_digest,
    )
    return EvidenceReceipt.model_validate(data)
