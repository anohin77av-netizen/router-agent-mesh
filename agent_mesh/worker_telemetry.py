"""One best-effort outcome per admitted Gateway dispatch, outside the task locks."""

from collections.abc import Container
from contextvars import ContextVar
from hashlib import sha256
from pathlib import Path
from subprocess import TimeoutExpired
from time import monotonic, time
from typing import Any

# ACP normalization can turn a provider timeout into a generic failure.
_acp_timeout: ContextVar[bool] = ContextVar("mesh_acp_timeout", default=False)


def observe_acp(raw: dict[str, Any]) -> None:
    execution = raw.get("execution")
    outcome = execution.get("outcome") if isinstance(execution, dict) else None
    if outcome in ("timeout", "timed_out") or raw.get("status") in ("timeout", "timed_out"):
        _acp_timeout.set(True)


def _timeout(result: dict[str, Any]) -> bool:
    execution = result.get("execution")
    return result.get("exitCode") == 124 or (
        isinstance(execution, dict) and execution.get("outcome") in ("timeout", "timed_out")
    )


def _classify(record: dict[str, Any], result: dict[str, Any], error: Exception | None) -> tuple[str, str | None]:
    state = (record.get("status") or {}).get("state")
    outcome = record.get("outcome")
    if state in ("canceled", "cancel_unconfirmed") or record.get("cancel_requested"):
        return "error", "canceled" if state == "canceled" else "cancel_unconfirmed"
    if type(error).__name__ == "AcpStallError":
        if getattr(error, "reason", None) == "STOP_LOOP":
            return "error", "agent_loop"
        return "timeout", "acp_stall"
    if isinstance(error, (TimeoutError, TimeoutExpired)) or type(error).__name__ == "QwenTransportTimeout":
        return "timeout", "transport_timeout"
    if (outcome == "timed_out" or _acp_timeout.get() or _timeout(result)
            or _timeout(result.get("agent_result") or {}) or _timeout(result.get("verification_result") or {})):
        return "timeout", "execution_timeout"
    if error is not None:
        return "error", "dispatch_error"
    if state == "completed" and outcome == "completed" and record.get("cli_exit") in (0, None):
        return "ok", None
    return "error", "cleanup_unconfirmed" if not outcome else "execution_failed"


class WorkerRun:
    def __init__(self, agents: Container[str]) -> None:
        self.agents = agents
        self.finished = False
        self.started_at = time()
        self.start = monotonic()
        self.token = _acp_timeout.set(False)

    def finish(self, state_dir: Path, task_id: str, payload: dict[str, Any], level: object,
               record: dict[str, Any] | None, result: dict[str, Any] | None, error: Exception | None,
               *, modular: bool = False) -> None:
        if self.finished:
            return
        self.finished = True
        try:
            if result is None and error is None:  # Execution claim refused.
                return
            latency = monotonic() - self.start
            from .context_levels import estimate_tokens
            from .unified_telemetry import record_bus_worker_run

            skill = payload.get("skill", "exec_argv")
            worker = "capability" if modular or skill != "exec_argv" else "exec_argv"
            if skill == "delegate_acp_session":  # Already validated against the gateway profile set.
                worker = payload["profile_id"]
            elif skill in ("delegate_cli_agent", "isolated_worktree_task"):
                default = "qwen" if skill == "delegate_cli_agent" else "dsh"
                agent = str(payload.get("agent") or default).lower()
                worker = agent if agent in self.agents else "unknown"
            status, failure = _classify(record or {}, result or {}, error)
            prompt = payload.get("prompt")
            try:
                count = estimate_tokens(prompt) if isinstance(prompt, str) else 0
            except Exception:
                count = 0
            extra_payload: dict[str, Any] = {
                "started_at": self.started_at,
                "task_sha256": sha256(task_id.encode()).hexdigest(),
                "read_only": skill == "delegate_cli_agent" or (
                    skill == "delegate_acp_session" and payload.get("read_only") is True
                ),
            }
            if worker == "capability":
                extra_payload["canonical_id"] = str(payload.get("capability") or skill)
            record_bus_worker_run(
                worker=worker, context_level=str(level) if level in ("L0_compact", "L0", "L1") else "raw",
                mode="async" if skill == "delegate_acp_session" and payload.get("mode") == "async" else "sync",
                input_tokens_est=count, latency_s=latency, status=status, failure_kind=failure,
                extra=extra_payload,
                log_path=state_dir / "bus_worker_runs.jsonl",
            )
        except Exception:
            # Metrics, including optional token estimation, must never change a task result.
            pass
        finally:
            _acp_timeout.reset(self.token)
