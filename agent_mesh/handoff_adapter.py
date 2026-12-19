"""Centralized idempotent HandoffAdapter bridging Gemini ingress surfaces to Agent Mesh.

Single Execution Authority invariant:
- ExecutionManager + TaskService (+ Windows Job Object) own all processes, attempts,
  deadlines, cancellations, and verified cleanup state.
- External surfaces (Web Gemini, Desktop MCP, Desktop UI) never spawn their own schedulers
  or shell processes; they submit strictly through HandoffAdapter.
"""

from __future__ import annotations

import atexit as atexit
from collections.abc import Mapping as Mapping
from concurrent.futures import ThreadPoolExecutor as ThreadPoolExecutor
from contextlib import closing as closing
from dataclasses import dataclass as dataclass, replace as replace
import hashlib as hashlib
import inspect as inspect
import json as json
import math as math
import os as os
from pathlib import Path as Path
import re as re
import secrets as secrets
import shutil as shutil
import sqlite3 as sqlite3
import sys as sys
import threading as threading
import time as time
from typing import Any as Any, Callable as Callable

from .bus_clocks import MAX_EXECUTION_BUDGET_S as MAX_EXECUTION_BUDGET_S, validate_budget as validate_budget
from .events import redact_secrets as redact_secrets
from .execution import ExecutionManager as ExecutionManager
from .qwen_shell_transport import (
    MAX_COMMAND_LENGTH as MAX_COMMAND_LENGTH,
    estimate_wrapped_length as estimate_wrapped_length,
)
from .session_modes import (
    DEFAULT_DELEGATE_INLINE_BYTES as DEFAULT_DELEGATE_INLINE_BYTES,
    DeliveryDriver as DeliveryDriver,
    DeliveryProbeResult as DeliveryProbeResult,
    HistoryCheckResult as HistoryCheckResult,
    NativeAcpDeliveryDriver as NativeAcpDeliveryDriver,
    READONLY_SESSION_TEMPLATES as READONLY_SESSION_TEMPLATES,
    TERMINAL_HANDOFF_STATUSES as TERMINAL_HANDOFF_STATUSES,
    VALID_BUSY_POLICIES as VALID_BUSY_POLICIES,
    VALID_SESSION_OPERATIONS as VALID_SESSION_OPERATIONS,
    compact_delegate_output as compact_delegate_output,
    get_profile_session_capabilities as get_profile_session_capabilities,
    validate_session_id as validate_session_id,
)
from .task_service import TaskService as TaskService
from .handoff.models import (
    VALID_SURFACES as VALID_SURFACES,
    _REPO_DSH_HEADLESS as _REPO_DSH_HEADLESS,
    _DSH_LEAF_TEMPLATE as _DSH_LEAF_TEMPLATE,
    _NATIVE_ACP_PROFILE_IDS as _NATIVE_ACP_PROFILE_IDS,
    _FORBIDDEN_AGY_SETTINGS_KEYS as _FORBIDDEN_AGY_SETTINGS_KEYS,
    READONLY_LEAF_TEMPLATES as READONLY_LEAF_TEMPLATES,
    WRITE_LEAF_TEMPLATES as WRITE_LEAF_TEMPLATES,
    _VALID_GROK_REASONING_EFFORTS as _VALID_GROK_REASONING_EFFORTS,
    _VALID_GROK_OUTPUT_FORMATS as _VALID_GROK_OUTPUT_FORMATS,
    _GROK_MAX_TURNS_CEILING as _GROK_MAX_TURNS_CEILING,
    _AGY_AUTO_STREAM_INPUT_CHARS as _AGY_AUTO_STREAM_INPUT_CHARS,
    _FORBIDDEN_WRITE_TOKENS as _FORBIDDEN_WRITE_TOKENS,
    HandoffError as HandoffError,
    HandoffConflictError as HandoffConflictError,
    HandoffWorkspaceError as HandoffWorkspaceError,
    HandoffNotFoundError as HandoffNotFoundError,
    HandoffValidationError as HandoffValidationError,
    HandoffRequest as HandoffRequest,
    _canonical_sha256 as _canonical_sha256,
    _unwrap_win32_cmd_wrapper as _unwrap_win32_cmd_wrapper,
    _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS as _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS,
    _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS as _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS,
    _norm_agy_setting_key as _norm_agy_setting_key,
    _validate_agy_settings_recursive as _validate_agy_settings_recursive,
    _mk7_redact_fallback as _mk7_redact_fallback,
    _build_agy_settings_args as _build_agy_settings_args,
    _build_agy_stream_input as _build_agy_stream_input,
    _resolve_agy_options as _resolve_agy_options,
    _resolve_grok_options as _resolve_grok_options,
    _parse_delegate_inline_budget as _parse_delegate_inline_budget,
    _apply_delegate_compaction as _apply_delegate_compaction,
    _readonly_exec_tokens as _readonly_exec_tokens,
    _row_get as _row_get,
    _session_key as _session_key,
)
from .handoff.parsers import (
    _extract_json_payload as _extract_json_payload,
    _TEXT_BLOCK_TYPES as _TEXT_BLOCK_TYPES,
    _join_text_blocks as _join_text_blocks,
    _extract_text_candidate as _extract_text_candidate,
    _extract_event_session_id as _extract_event_session_id,
    _extract_session_id_from_parsed as _extract_session_id_from_parsed,
    _extract_structured_payload as _extract_structured_payload,
    _parse_dsh_ndjson_events as _parse_dsh_ndjson_events,
    extract_dsh_ndjson_result as extract_dsh_ndjson_result,
    _parse_agent_response as _parse_agent_response,
)
from .handoff.store import (
    _HANDOFF_BINDING_MIGRATIONS as _HANDOFF_BINDING_MIGRATIONS,
    HandoffStoreMixin,
)
from .handoff.runners import (
    HandoffRunnerMixin,
)
from .handoff.reconciler import (
    HandoffReconcilerMixin,
)


# Preserve module annotations for callers inspecting the original constants.
_DSH_LEAF_TEMPLATE: list[str]
READONLY_LEAF_TEMPLATES: dict[str, list[str]]
WRITE_LEAF_TEMPLATES: dict[str, list[str]]
_HANDOFF_BINDING_MIGRATIONS: tuple[tuple[str, str], ...]


class HandoffAdapter(HandoffReconcilerMixin, HandoffRunnerMixin, HandoffStoreMixin):
    """Durable, idempotent handoff gateway sitting strictly on top of TaskService."""

    def __init__(
        self,
        state_dir: str | Path,
        workspace: str | Path,
        *,
        task_service: TaskService | None = None,
        execution_manager: ExecutionManager | None = None,
        provider: str = "direct",
        supervisor: Any = None,
        allow_custom_argv: bool = False,
        trusted_readonly_argv: tuple[tuple[str, ...], ...] = (),
        max_workers: int = 4,
        max_inflight: int | None = None,
        delivery_drivers: dict[str, DeliveryDriver] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.workspace = Path(workspace).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.workspace.mkdir(parents=True, exist_ok=True)
        if self.state_dir == self.workspace or self.state_dir.is_relative_to(self.workspace):
            raise HandoffValidationError("state_dir must reside outside the execution workspace")

        self.execution_manager = execution_manager or ExecutionManager(
            state_dir=self.state_dir,
            workspace=self.workspace,
            provider=provider,
            supervisor=supervisor,
        )
        self.task_service = task_service or TaskService(
            state_dir=self.state_dir,
            workspace=self.workspace,
            execution_manager=self.execution_manager,
        )
        self.db_path = self.state_dir / "handoff.sqlite3"
        self.allow_custom_argv = bool(allow_custom_argv)
        # Only the adapter owner can authorize an exact custom read-only command.
        self._trusted_readonly_argv = frozenset(trusted_readonly_argv)

        if type(max_workers) is not int or max_workers < 1:
            raise HandoffValidationError("max_workers must be an int >= 1")
        inflight_limit = max_workers if max_inflight is None else max_inflight
        if type(inflight_limit) is not int or inflight_limit < 1:
            raise HandoffValidationError("max_inflight must be an int >= 1")
        self._max_workers = max_workers
        self._max_inflight = inflight_limit
        self._executor = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="handoff")
        atexit.register(self._shutdown_executor)

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._session_cond = threading.Condition(self._lock)
        self._inflight: dict[str, Any] = {}
        self._reconciling: set[str] = set()
        self._cancel_events: dict[str, threading.Event] = {}
        self._session_active: dict[tuple[str, str, str], str] = {}
        self._delivery_drivers: dict[str, DeliveryDriver] = {
            k.lower().strip(): v for k, v in (delivery_drivers or {}).items()
        }
        self._auto_acp_drivers: dict[tuple[str, tuple[str, ...]], NativeAcpDeliveryDriver] = {}
        self._auto_acp_guards: dict[frozenset[str], Any] = {}
        self._init_db()

    def _shutdown_executor(self) -> None:
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            return

    def _await_worker(self, worker: Any, timeout: float) -> None:
        if worker is None:
            return
        result = getattr(worker, "result", None)
        if callable(result):
            try:
                result(timeout=timeout)
            except Exception:
                return
            return
        join = getattr(worker, "join", None)
        if callable(join):
            join(timeout=timeout)

    def start_session(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(replace(req, operation="start"), wait=wait, on_complete=on_complete)

    def resume_session(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(replace(req, operation="resume"), wait=wait, on_complete=on_complete)

    def fork_session(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(replace(req, operation="fork"), wait=wait, on_complete=on_complete)

    def deliver_existing(
        self,
        req: HandoffRequest,
        *,
        wait: bool = True,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        return self.submit_handoff(
            replace(req, operation="deliver_existing"), wait=wait, on_complete=on_complete
        )

    def process_start_count(self, mesh_task_id: str) -> int:
        events = self.task_service.get_mesh_events(task_id=mesh_task_id)
        return sum(1 for e in events if getattr(e, "kind", None) == "execution_started")
