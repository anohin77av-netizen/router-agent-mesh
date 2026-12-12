"""Separate the bus clocks.

Qwen 0.26.9 aborts every shell RPC at 120 seconds (``SHELL_COMMAND_TIMEOUT_MS``).
That constant is not a setting. The shell RPC stays under that ceiling. A longer
execution budget belongs to a detached child, not to the shell call. Delivery
slack is only how long a socket may wait for bytes after the RPC budget; it is
not added to the child's lifetime.
"""

from __future__ import annotations

from dataclasses import dataclass
import math

# Hard server fact for the installed qwen 0.26.9 package. Not raised here.
SHELL_RPC_CEILING_S = 120.0
# Synchronous shell work stays this far under the ceiling, before slack.
SHELL_RPC_SAFE_S = 90.0
# Spawn RPC used when the execution budget does not fit in one shell call.
DETACH_RPC_S = 30.0
DELIVERY_SLACK_S = 5.0
MAX_EXECUTION_BUDGET_S = 3600.0


@dataclass(frozen=True)
class BudgetPolicy:
    default_turn_budget_s: float = 120.0
    max_turn_budget_s: float = 3600.0
    default_session_lifetime_s: float = 7200.0
    max_session_lifetime_s: float = 28800.0
    default_idle_timeout_s: float = 600.0
    handshake_timeout_s: float = 15.0
    rpc_timeout_s: float = 30.0
    cancel_grace_s: float = 5.0
    reconnect_grace_s: float = 15.0
    allow_unlimited: bool = False


@dataclass(frozen=True)
class EffectiveBudget:
    budget_s: float
    source: str
    is_unlimited: bool = False


def validate_budget(
    requested_s: float | None,
    *,
    default_s: float = 120.0,
    policy_max_s: float = 3600.0,
    allow_unlimited: bool = False,
    source: str = "task",
) -> EffectiveBudget:
    """Validate requested budget against policy bounds.

    - Task request has priority over profile default, but not over policy max.
    - Exceeding policy_max_s raises ValueError (silent truncation is prohibited).
    - bool, NaN, Infinity, and non-positive numbers are rejected.
    """
    if requested_s is None:
        return EffectiveBudget(budget_s=float(default_s), source="default")
    if isinstance(requested_s, bool) or not isinstance(requested_s, (int, float)):
        raise ValueError(f"budget must be a finite number, got {type(requested_s).__name__}")
    if not math.isfinite(requested_s) or requested_s <= 0:
        raise ValueError(f"budget must be finite and positive, got {requested_s}")
    val = float(requested_s)
    if not allow_unlimited and val > policy_max_s:
        raise ValueError(f"requested budget {val}s exceeds maximum policy limit {policy_max_s}s")
    return EffectiveBudget(budget_s=val, source=source)



@dataclass(frozen=True)
class ExecutionClocks:
    execution_budget_s: float
    shell_rpc_s: float
    delivery_slack_s: float
    socket_timeout_s: float
    detach: bool


def execution_clocks(
    execution_budget_s: float,
    *,
    delivery_slack_s: float = DELIVERY_SLACK_S,
    shell_rpc_safe_s: float = SHELL_RPC_SAFE_S,
    detach_rpc_s: float = DETACH_RPC_S,
    ceiling_s: float = SHELL_RPC_CEILING_S,
) -> ExecutionClocks:
    """Split one requested budget into a shell RPC and a child lifetime.

    ``socket_timeout_s`` is the shell read budget plus delivery slack.
    It is always below ``ceiling_s``. ``execution_budget_s`` is not increased
    by that slack and does not include queue wait.
    """
    budget = float(execution_budget_s)
    slack = float(delivery_slack_s)
    if slack < 0:
        raise ValueError("delivery slack must be non-negative")
    if slack >= ceiling_s:
        raise ValueError("delivery slack leaves no room under the Qwen shell ceiling")
    max_sync = min(float(shell_rpc_safe_s), ceiling_s - slack - 1.0)
    spawn_rpc = min(float(detach_rpc_s), ceiling_s - slack - 1.0)
    if spawn_rpc <= 0 or max_sync <= 0:
        raise ValueError("shell RPC budget must stay under the Qwen shell ceiling")
    if budget > max_sync:
        shell = spawn_rpc
        detach = True
    else:
        shell = budget
        detach = False
    socket_timeout = shell + slack
    if socket_timeout >= ceiling_s:
        raise ValueError("shell socket timeout crosses the Qwen 120s ceiling")
    return ExecutionClocks(
        execution_budget_s=budget,
        shell_rpc_s=shell,
        delivery_slack_s=slack,
        socket_timeout_s=socket_timeout,
        detach=detach,
    )


def client_delivery_wait_s(execution_budget_s: float) -> float:
    """How long an MCP/ACP/HTTP client may block waiting for the task record.

    This wait is not the shell RPC and is not added to the child budget.
    """
    return float(execution_budget_s) + DELIVERY_SLACK_S
