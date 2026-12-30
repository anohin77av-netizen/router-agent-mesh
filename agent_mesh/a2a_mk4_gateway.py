"""A2A Protocol v1.0 JSON-RPC 2.0 Gateway backed by QwenServeSupervisor (MK4).

Exposes:
- ``GET /.well-known/agent-card.json`` and ``GET /agent-card.json``
- ``GET /health`` (MK7-safe supervisor snapshot)
- ``POST /`` or ``POST /a2a/v1`` (JSON-RPC 2.0: ``message/send``, ``tasks/send``,
  ``tasks/get``, ``tasks/cancel``, ``tasks/wait_any``; skill ``delegate_acp_session``)
- ``POST /mcp`` (JSON-RPC 2.0 MCP tools: task delegation and protected board/inbox)
"""

# ruff: noqa: F401, E402
from __future__ import annotations

from agent_mesh.gateway.acceptance_gate import AcceptanceGate

from collections.abc import Callable, Mapping
from concurrent.futures import Future
from contextlib import nullcontext
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import asyncio
from functools import partial
import hashlib
import importlib
import inspect
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agent_mesh.bus_clocks import MAX_EXECUTION_BUDGET_S, validate_budget
from agent_mesh.a2a_versions import dispatch_a2a
from agent_mesh.bus_config import ScopedTokenRegistry, _has_scope, write_private_file
from agent_mesh.events import EventProvenance, redact_secrets
from agent_mesh.worker_telemetry import WorkerRun, observe_acp
from agent_mesh.verification import WorktreeLease, WorktreeLeaseBusyError, verify_tests
from agent_mesh.bus_lifecycle import (
    authorize,
    owner_key_for_token,
    sign_hop,
    verify_hop,
)
from agent_mesh.deterministic_dispatcher import (
    get_process_create_time,
    is_same_live_process,
    kill_verified_process_tree,
    snapshot_process_tree,
)
from agent_mesh.qwen_serve_supervisor import (
    QwenTransportError,
)
from agent_mesh.qwen_shell_transport import (
    MAX_COMMAND_LENGTH,
    estimate_wrapped_length,
)
from agent_mesh.task_service import TaskService
from agent_mesh.worktree_isolation import GitWorktreeManager

from agent_mesh.gateway.cli_options import (
    _ALWAYS_FORBIDDEN_AGY_SETTINGS_KEYS,
    _READONLY_FORBIDDEN_AGY_SETTINGS_KEYS,
    _trim_utf8,
    _clean_opt_str,
    _bounded_float,
    _norm_agy_key,
    _validate_agy_settings_recursive,
    _mk7_redact_fallback,
    _gateway_agy_settings_args,
    _gateway_agy_stream_input,
    _extract_headless_cli_output,
    build_agy_settings_args,
    build_agy_stream_input,
)
from agent_mesh.gateway.constants import (
    PROJECT_ROOT,
    _MESH_META_METHODS,
    _MODULAR_CALL_METHODS,
    _STAGE_CONTROL_METHODS,
    _INVOCATION_METADATA_KEYS,
    _REPO_DSH_HEADLESS,
    _DSH_HEADLESS_TEMPLATE,
    _ACP_SESSION_SKILL,
    _PIPELINE_SKILL,
    _ASYNC_CAPABLE_SKILLS,
    _PIPELINE_NAMES,
    _ACP_PROFILES,
    _ACP_VALID_OPERATIONS,
    _ACP_VALID_REASONING_EFFORTS,
    _ACP_SUMMARY_MAX_BYTES,
    _ACP_MAX_FALLBACKS,
    _ACP_SAFE_TASK_DIR_RE,
    _ACP_WORKER_OWNER_RE,
    _ACP_BOARD_MCP_TOOLS,
    _ACP_READ_MCP_TOOLS,
    _WAIT_ANY_MAX_IDS,
    _WAIT_ANY_TERMINAL_STATES,
    AGENT_ARGV_TEMPLATES,
)
from agent_mesh.gateway.jsonrpc_router import (
    _bearer,
    _rpc_error,
    _rpc_error_from_exception,
    _as_int,
)
from agent_mesh.gateway.skills_execution import SkillsExecutionMixin
from agent_mesh.gateway.acp_dispatch_mixin import AcpDispatchMixin
from agent_mesh.gateway.jsonrpc_router import JsonRpcRouterMixin
from agent_mesh.gateway.http_server import (
    _SharedMcpHealthProbe,
    build_agent_card,
    create_a2a_http_server,
    serve_a2a_gateway,
)

__all__ = [
    "MK4A2AGateway",
    "build_agent_card",
    "get_process_create_time",
    "is_same_live_process",
    "kill_verified_process_tree",
    "snapshot_process_tree",
]


class MK4A2AGateway(SkillsExecutionMixin, AcpDispatchMixin, JsonRpcRouterMixin):
    """Core A2A JSON-RPC 2.0 dispatcher integrated with QwenServeSupervisor."""


    def __init__(
        self,
        supervisor: Any,
        *,
        repo_root: Path = PROJECT_ROOT,
        token_registry: ScopedTokenRegistry | None = None,
        task_service: TaskService | None = None,
        state_dir: Path | None = None,
        allow_custom_argv: bool = False,
        test_runner_dispatch: Any = None,
        test_tree_observer: Any = None,
        test_backend_requires_attestation: bool = False,
        test_receipt_verifier: Any = None,
        contract_hook: Any = None,
        acp_dispatcher: Any = None,
        acp_dispatcher_factory: Callable[[], Any] | None = None,
        gateway_url: str | None = None,
    ) -> None:
        # ACP sessions: ``acp_dispatcher`` is an object with ``dispatch(request)``
        # or a plain ``callable(request)``; ``acp_dispatcher_factory`` builds one
        # lazily on first use. Neither is required by existing callers.
        self.acp_dispatcher = acp_dispatcher
        self.acp_dispatcher_factory = acp_dispatcher_factory
        self._acp_dispatcher_lock = threading.Lock()
        self.gateway_url = (
            gateway_url.rstrip("/")
            if isinstance(gateway_url, str) and gateway_url.strip()
            else None
        )
        self._acp_worker_tokens_lock = threading.Lock()
        self._acp_worker_tokens: dict[str, tuple[str, Path]] = {}
        self.allow_custom_argv = allow_custom_argv
        self.test_runner_dispatch = test_runner_dispatch
        self.test_tree_observer = test_tree_observer
        self.test_backend_requires_attestation = test_backend_requires_attestation
        self.test_receipt_verifier = test_receipt_verifier
        self.contract_hook = contract_hook
        self.supervisor = supervisor
        self.repo_root = repo_root.resolve()
        self.worktree_mgr = GitWorktreeManager(self.repo_root, self.supervisor)
        self.token_registry = token_registry or ScopedTokenRegistry(
            tokens_by_role={
                "operator": secrets.token_urlsafe(32),
                "worker": secrets.token_urlsafe(32),
                "observer": secrets.token_urlsafe(32),
            }
        )
        from agent_mesh.workspace_runtime import resolve_runtime_paths

        s_dir = state_dir or resolve_runtime_paths(workspace=self.repo_root).state_dir
        self.state_dir = s_dir
        self.task_service = task_service or TaskService(state_dir=s_dir, workspace=self.repo_root)
        self._book = self.task_service._book
        self._hop_secret = secrets.token_bytes(32)
        self._cancel_events: dict[str, threading.Event] = {}
        self._stop_locks: dict[str, threading.Lock] = {}
        self._verification_attempts: dict[str, dict[str, Any]] = {}
        self._acceptance_gate = AcceptanceGate()

    def issue_hop(self, depth: int = 1) -> str:
        """Server-signed hop. JSON and environment cannot mint one."""
        return sign_hop(self._hop_secret, depth)
