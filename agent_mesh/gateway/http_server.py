"""HTTP transport, agent card and server bootstrap for the MK4 gateway."""

from __future__ import annotations


from collections.abc import Callable, Mapping
from concurrent.futures import Future
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from functools import partial
import inspect
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agent_mesh.a2a_versions import dispatch_a2a
from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.events import redact_secrets
from agent_mesh.gateway.constants import (
    PROJECT_ROOT,
    _MESH_META_METHODS,
    _STAGE_CONTROL_METHODS,
)
from agent_mesh.gateway.jsonrpc_router import (
    _rpc_error,
)


def _gateway_cls() -> Any:
    from agent_mesh.a2a_mk4_gateway import MK4A2AGateway

    return MK4A2AGateway


def build_agent_card(host: str = "127.0.0.1", port: int = 4940) -> dict[str, Any]:
    return {
        "name": "router-v6-mk4-a2a-bus",
        "description": (
            "Router v6 Multi-Agent Bus over MK4 QwenServeSupervisor "
            "(SHA-256 demux, 8-slot concurrency, per-worktree SessionPool quarantine)."
        ),
        "url": f"http://{host}:{port}",
        "version": "1.0.0",
        "protocolVersion": "1.0",
        "supportedInterfaces": [
            {"url": f"http://{host}:{port}/a2a/v1", "protocolBinding": "JSONRPC", "protocolVersion": version}
            for version in ("1.0", "0.3")
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": True,
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "skills": [
            {
                "id": "exec_argv",
                "name": "Execute Safe Argv in Worktree",
                "description": "Execute strict argv list via MK4 demux wrapper with SHA-256 verification.",
                "tags": ["mk4", "shell", "verification"],
            },
            {
                "id": "delegate_cli_agent",
                "name": "Delegate Task to CLI Agent (Grok, Cursor, DSH, Qwen, agy)",
                "description": "Spill prompt to temporary worktree file and invoke target CLI agent safely.",
                "tags": ["a2a", "grok", "cursor", "dsh", "qwen", "agy"],
            },
            {
                "id": "isolated_worktree_task",
                "name": "Run Agent inside Fresh Git Worktree + Verification Gate",
                "description": "Create .worktrees/T_<id>, run CLI agent, run pytest verification, return git diff artifact.",
                "tags": ["worktree", "git", "verification-gate"],
            },
        ],
    }


class _SharedMcpHealthProbe:
    """Thread-safe, TTL-cached HTTP GET probe for Shared MCP /healthz."""

    def __init__(self, *, timeout_s: float = 2.0, default_ttl_s: float = 1.5) -> None:
        self._timeout_s = min(3.0, max(0.05, float(timeout_s)))
        self._default_ttl_s = max(0.0, float(default_ttl_s))
        self._lock = threading.Lock()
        self._generation = 0
        self._inflight: dict[tuple[int, str], Future[dict[str, Any]]] = {}
        self._cached_at: float | None = None
        self._cached_url: str | None = None
        self._cached_result: dict[str, Any] | None = None
        self._last_ok_at: str | None = None

    @staticmethod
    def resolve_port() -> int:
        raw_port = (os.environ.get("ROUTER_SHARED_MCP_PORT") or "8766").strip()
        try:
            port = int(raw_port)
            if 1 <= port <= 65535:
                return port
        except ValueError:
            pass
        return 8766

    @staticmethod
    def resolve_url() -> str:
        explicit = (os.environ.get("ROUTER_SHARED_MCP_HEALTH_URL") or "").strip()
        if explicit:
            return explicit
        return f"http://127.0.0.1:{_SharedMcpHealthProbe.resolve_port()}/healthz"

    def _effective_ttl(self) -> float:
        raw_ttl = (os.environ.get("ROUTER_HEALTH_CACHE_TTL_S") or "").strip()
        if not raw_ttl:
            return self._default_ttl_s
        try:
            return max(0.0, float(raw_ttl))
        except ValueError:
            return self._default_ttl_s

    def _probe_once(self, url: str) -> tuple[str, float]:
        t0 = time.monotonic()
        state = "DOWN"
        conn: HTTPConnection | None = None
        try:
            parsed = urlsplit(url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            if scheme not in {"http", "https"} or not host:
                raise ValueError(f"Invalid shared MCP health URL: {url!r}")
            port = parsed.port or (443 if scheme == "https" else 80)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
            conn_cls = HTTPSConnection if scheme == "https" else HTTPConnection
            conn = conn_cls(host, port, timeout=self._timeout_s)
            conn.request("GET", req_path, headers={"Accept": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            raw_body = resp.read(65536)
            if resp.status == 200:
                body: Any = None
                if raw_body:
                    try:
                        body = json.loads(raw_body.decode("utf-8"))
                    except (ValueError, UnicodeError):
                        body = None
                if isinstance(body, dict):
                    raw_state = str(body.get("state") or "").strip().lower()
                    raw_status = str(body.get("status") or "").strip().lower()
                    if raw_state == "warming":
                        state = "WARMING"
                    elif raw_state in {"ready", "ok", "up", "healthy"} or raw_status == "ok" or body.get("ok") is True:
                        state = "READY"
                    else:
                        state = "DOWN"
                else:
                    state = "DOWN"
            else:
                state = "DOWN"
        except Exception:
            state = "DOWN"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return state, latency_ms

    def __call__(self, *, force: bool = False, include_meta: bool = False) -> dict[str, Any]:
        url = self.resolve_url()
        ttl_s = self._effective_ttl()
        with self._lock:
            now_mono = time.monotonic()
            if (
                not force
                and ttl_s > 0.0
                and self._cached_result is not None
                and self._cached_at is not None
                and self._cached_url == url
                and (now_mono - self._cached_at) < ttl_s
            ):
                cached = dict(self._cached_result)
                if include_meta:
                    cached["_from_cache"] = True
                return cached

            key = (self._generation, url)
            flight = self._inflight.get(key)
            leader = flight is None
            if flight is None:
                flight = self._inflight[key] = Future()

        if leader:
            try:
                state, latency_ms = self._probe_once(url)
                with self._lock:
                    current = key[0] == self._generation
                    if current and state == "READY":
                        self._last_ok_at = datetime.now(timezone.utc).isoformat()
                    result = {
                        "state": state,
                        "latency_ms": latency_ms,
                        "last_ok_at": self._last_ok_at,
                    }
                    if current:
                        self._cached_at = time.monotonic()
                        self._cached_url = url
                        self._cached_result = dict(result)
                flight.set_result(result)
            except BaseException as exc:
                flight.set_exception(exc)
                raise
            finally:
                with self._lock:
                    self._inflight.pop(key, None)

        result = dict(flight.result())
        if include_meta:
            result["_from_cache"] = False
        return result

    def invalidate(self) -> None:
        with self._lock:
            self._generation += 1
            self._cached_at = None
            self._cached_result = None


def create_a2a_http_server(
    supervisor: Any,
    *,
    host: str = "127.0.0.1",
    port: int = 4940,
    token_registry: ScopedTokenRegistry | None = None,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    allow_custom_argv: bool = False,
    shared_token_provider: Any = None,
    include_kompas_pipe: bool = False,
    test_runner_dispatch: Any = None,
    test_tree_observer: Any = None,
    test_receipt_verifier: Any = None,
    contract_hook: Any = None,
    modular_mcp_tools: bool | None = None,
    enforce_all_catalog: bool = False,
    enforce_read_only_and_cancel: bool = False,
    worktree_verifier: Any = None,
    shared_mcp_health_probe: Callable[[], dict[str, Any]] | None = None,
    role_default_scopes: Mapping[str, tuple[str, ...]] | None = None,
    post_run_filter: Any = None,
    enable_default_stage3_guards: bool = True,
    auto_issue_two_step_permits: bool | None = None,
    trusted_readonly_argv: tuple[tuple[str, ...], ...] = (),
) -> ThreadingHTTPServer:
    """Create the unified ThreadingHTTPServer serving A2A, /mcp, /mcp/gemini, and /api/gemini-web/*."""
    from agent_mesh.registry import AppRegistry, McpAppModule, RouteSpec, RuntimeContext
    from agent_mesh.chatgpt_web_ingress import (
        ChatGptConsultationStore,
        ChatGptOperatorModule,
        ChatGptWebIngress,
    )
    from agent_mesh.codex_message_board_mcp import CodexMessageBoard
    from agent_mesh.adapters.persistent_staging import PersistentStagingStore, StagingIsolationError
    from agent_mesh.gateway_contract_hook import GatewayContractHook, wp4_production_enforce_requested
    from agent_mesh.gemini_desktop_ui_adapter import GeminiDesktopUIAdapter
    from agent_mesh.gemini_mcp_ingress import GeminiMcpIngress
    from agent_mesh.gemini_web_ingress import GeminiWebIngress
    from agent_mesh.router_bus_mcp import RouterBusMcpServer, modular_tools_enabled

    context = RuntimeContext.create(repo_root=repo_root or PROJECT_ROOT, state_dir=state_dir,
                                    allow_custom_argv=allow_custom_argv,
                                    trusted_readonly_argv=trusted_readonly_argv)
    modular_enabled = modular_tools_enabled() if modular_mcp_tools is None else modular_mcp_tools
    enforce_requested = os.getenv("AUTHORITY_MODE", "shadow").lower() == "enforce"
    enable_contract_hook = worktree_verifier is not None or os.getenv("CAPABILITY_CATALOG_PATH") or modular_enabled or (
        enforce_requested and (
            enforce_all_catalog or enforce_read_only_and_cancel or wp4_production_enforce_requested()
        )
    )
    if contract_hook is None and enable_contract_hook:
        from agent_mesh.contracts.execution_contracts import AuthorityMode
        from agent_mesh.storage.authority_store import SQLiteV7AuthorityClient

        mode = AuthorityMode(os.environ.get("AUTHORITY_MODE", "shadow").lower())
        v7_client = (
            SQLiteV7AuthorityClient(state_dir=context.state_dir, repo_root=context.workspace)
            if mode == AuthorityMode.ENFORCE else None
        )
        eff_auto_issue = (
            os.environ.get("ROUTER_AUTO_ISSUE_TWO_STEP_PERMITS", "0").strip().lower()
            in {"1", "true", "yes", "on"}
            if auto_issue_two_step_permits is None
            else bool(auto_issue_two_step_permits)
        )
        try:
            contract_hook = GatewayContractHook.from_runtime(
                repo_root=context.workspace, state_dir=context.state_dir,
                authority_mode=mode, v7_client=v7_client,
                enforce_all_catalog=enforce_all_catalog,
                enforce_read_only_and_cancel=enforce_read_only_and_cancel,
                role_default_scopes=role_default_scopes,
                grant_operator_catalog_scopes=(role_default_scopes is None),
                worktree_verifier=worktree_verifier,
                auto_issue_two_step_permits=eff_auto_issue,
                post_run_filter=post_run_filter,
            )
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Standalone Agent Mesh core does not bundle the Router workstation capability catalog: {exc}. "
                "Set CAPABILITY_CATALOG_PATH or run without MODULAR_MCP_TOOLS / AUTHORITY_MODE=enforce."
            ) from exc
    elif contract_hook is not None and worktree_verifier is not None:
        contract_hook.worktree_verifier = worktree_verifier
    if contract_hook is not None and post_run_filter is not None:
        contract_hook.post_run_filter = post_run_filter
    from agent_mesh.stage_kit_board import BoardLease, StageKitPolicy, stage_kits_enabled
    stage_enabled = stage_kits_enabled()
    if stage_enabled and contract_hook is None:
        raise ValueError("MESH_STAGE_KITS_ENABLED requires a contract hook and capability catalog")
    if stage_enabled and getattr(contract_hook, "stage_kit_policy", None) is None:
        try:
            import router_mesh_extensions.adapters.stage_kit_bridge as stage_kit_bridge

        except ModuleNotFoundError as exc:
            if exc.name not in {"router_mesh_extensions", "router_mesh_extensions.adapters",
                                "router_mesh_extensions.adapters.stage_kit_bridge"}:
                raise
            from agent_mesh import stage_kit_board as stage_kit_bridge
        loaded_policy = stage_kit_bridge.load_stage_kit_policy_from_env()
        if loaded_policy is None:
            raise ValueError("Stage policy enabled but no policy loaded")
        contract_hook.stage_kit_policy = loaded_policy
    active_policy = getattr(contract_hook, "stage_kit_policy", None)
    if stage_enabled:
        domains = getattr(active_policy, "governed_modules", None) or ()
        prefixes = getattr(active_policy, "governed_prefixes", None) or ()
        if not any(isinstance(v, str) and v.strip() for v in (*domains, *prefixes)):
            raise ValueError("Loaded stage kit policy has empty governed scope")
    if isinstance(active_policy, StageKitPolicy):
        active_policy.current_epoch = contract_hook.stage_authority_epoch
    adapter_client = None
    execution_client = None
    staging_store: PersistentStagingStore | None = None
    if (
        contract_hook is not None and not getattr(contract_hook, "modular_adapters_enabled", False)
        and getattr(getattr(contract_hook, "catalog", None), "catalog_version", None) in {"3.0.0", "3.0.1"}
    ):
        try:
            from router_mesh_extensions.adapters.mcp_http_client import McpHttpClient
            from router_mesh_extensions.adapters.registry import AdapterRegistry
            from router_mesh_extensions.adapters.two_step_adapter import TwoStepProposeConfirmAdapter
        except ModuleNotFoundError:
            try:
                from agent_mesh.adapters.mcp_http_client import McpHttpClient
                from agent_mesh.adapters.registry import AdapterRegistry
                from agent_mesh.adapters.two_step_adapter import TwoStepProposeConfirmAdapter
            except ModuleNotFoundError as exc:
                raise RuntimeError(
                    "Workstation modular adapters (router_mesh_extensions.adapters or agent_mesh.adapters) "
                    "are not bundled in the standalone Agent Mesh core wheel. "
                    "Run in standalone mode or install the Router workstation package."
                ) from exc

        provider = shared_token_provider or (lambda: os.environ.get("ROUTER_V6_SHARED_MCP_TOKEN", ""))
        shared_mcp_port = _SharedMcpHealthProbe.resolve_port()
        client_options: dict[str, Any] = {"port": shared_mcp_port}
        explicit_tok = os.environ.get("ROUTER_SHARED_MCP_TOKEN_FILE", "").strip()
        try:
            from router_mesh_extensions.adapters.mcp_http_client import load_token_resolver_from_file
        except ImportError:
            load_token_resolver_from_file = None
        if (
            explicit_tok and load_token_resolver_from_file is not None
            and "token_resolver" in inspect.signature(McpHttpClient.__init__).parameters
        ):
            client_options["token_resolver"] = load_token_resolver_from_file(Path(explicit_tok))
        adapter_client = McpHttpClient(provider, context.state_dir, **client_options)
        # The runtime anomaly broker deadline is 2400 seconds, including serial samples.
        execution_client = McpHttpClient(
            provider, context.state_dir, pool_size=2, timeout_s=2410, **client_options
        )
        if enable_default_stage3_guards:
            from agent_mesh.adapters.worktree_verifier import WorktreeEvidenceVerifier
            from agent_mesh.pipeline_anomaly_filter import PostRunEgressFilter

            try:
                outside_workspace = not context.state_dir.resolve().is_relative_to(context.workspace.resolve())
            except (OSError, RuntimeError, ValueError):
                outside_workspace = False
            if outside_workspace:
                try:
                    staging_store = PersistentStagingStore(
                        context.state_dir / "two_step_staging.sqlite3", forbidden_worktrees=(context.workspace,),
                    )
                except StagingIsolationError:
                    pass
            if getattr(contract_hook, "worktree_verifier", None) is None:
                contract_hook.worktree_verifier = WorktreeEvidenceVerifier(adapter_client)
            scripts_dir = context.workspace
            if (
                getattr(contract_hook, "post_run_filter", None) is None
                and ((scripts_dir / "config_anomaly.py").is_file() or (scripts_dir / "scripts").is_dir())
            ):
                default_filter = PostRunEgressFilter(
                    scripts_dir=scripts_dir,
                    mode=contract_hook.policy_snapshot().mode,
                    allow_inline_suppress=False,
                    artifact_dir=context.state_dir / "egress_artifacts",
                )
                contract_hook.post_run_filter = default_filter
                contract_hook._default_stage3_post_run_filter = default_filter
        adapter_registry = AdapterRegistry(
            adapter_client, context.workspace, execution_client=execution_client, staging_store=staging_store,
        )
        adapter_registry.two_step = TwoStepProposeConfirmAdapter(
            adapter_client,
            context.workspace,
            staging_store=staging_store,
            local_single_file_writes=True,
        )
        adapter_registry.bind_to_hook(contract_hook)
    use_shared_router = (
        test_runner_dispatch is None and test_tree_observer is None and shared_token_provider is not None
    )
    if use_shared_router:
        from agent_mesh.router_test_backend import dispatch_router_test, observe_router_test_workspace

        test_runner_dispatch = partial(dispatch_router_test, token_provider=shared_token_provider)
        test_tree_observer = observe_router_test_workspace
        if test_receipt_verifier is None:
            try:
                from router_mesh_extensions.receipts import verify_test_receipt
            except ModuleNotFoundError as exc:
                if exc.name not in {"router_mesh_extensions", "router_mesh_extensions.receipts"}:
                    raise
            else:
                test_receipt_verifier = verify_test_receipt
    gateway = _gateway_cls()(supervisor, repo_root=context.workspace,
                           token_registry=token_registry, state_dir=context.state_dir,
                           task_service=context.task_service, allow_custom_argv=allow_custom_argv,
                           test_runner_dispatch=test_runner_dispatch, test_tree_observer=test_tree_observer,
                           test_backend_requires_attestation=use_shared_router or test_receipt_verifier is not None,
                           test_receipt_verifier=test_receipt_verifier,
                           contract_hook=contract_hook)
    registry = AppRegistry(context)
    board = CodexMessageBoard(storage_path=context.state_dir / "message_board.sqlite3")
    mcp_server = RouterBusMcpServer(
        gateway_url=f"http://{host}:{port}", bearer_token="", board=board,
        token_registry=gateway.token_registry, require_auth=True,
        gateway_dispatch_fn=gateway.handle_jsonrpc,
        contract_hook=contract_hook, modular_mcp_tools=modular_enabled,
    )
    handoff_adapter = context.handoff_adapter
    from agent_mesh.acp_contract_guard import (
        ACP_SUPPORTED_OPERATIONS,
        AcpContractGuard,
        resolve_acp_native_allowlist,
    )
    from agent_mesh.session_modes import NativeAcpDeliveryDriver

    native_allowlist = resolve_acp_native_allowlist()
    acp_guard = AcpContractGuard(
        state_dir=context.state_dir,
        repo_root=context.workspace,
        native_allowlist=native_allowlist,
        single_agent_pilot=False,
    )
    for agent_id in sorted(native_allowlist):
        if agent_id in ACP_SUPPORTED_OPERATIONS:
            handoff_adapter.register_delivery_driver(
                agent_id,
                NativeAcpDeliveryDriver(
                    state_dir=context.state_dir,
                    agent_id=agent_id,
                    acp_guard=acp_guard,
                ),
            )
    if "codex_acp" in native_allowlist and "codex_acp" in ACP_SUPPORTED_OPERATIONS:
        handoff_adapter.register_delivery_driver(
            "codex",
            NativeAcpDeliveryDriver(
                state_dir=context.state_dir,
                agent_id="codex_acp",
                acp_guard=acp_guard,
            ),
        )
    handoff_adapter.reconcile_deliveries(auto_retry_dedup=False)
    gemini_desktop_ui = GeminiDesktopUIAdapter(handoff_adapter, state_dir=context.state_dir)
    gemini_mcp = GeminiMcpIngress(handoff_adapter, token_registry=gateway.token_registry,
                                base_url=f"http://{host}:{port}",
                                desktop_ui_adapter=gemini_desktop_ui, app_registry=registry)
    gemini_web = GeminiWebIngress(handoff_adapter, token_registry=gateway.token_registry,
                                 allowed_origins={"https://gemini.google.com"}, strict_origin=True)
    consult_store = ChatGptConsultationStore(context.task_service)
    chatgpt_operator = ChatGptOperatorModule(consult_store, token_registry=gateway.token_registry)
    chatgpt_web = ChatGptWebIngress(
        consult_store, token_registry=gateway.token_registry, base_url=f"http://{host}:{port}",
    )
    registry.register(gemini_mcp)
    registry.register(gemini_web)
    registry.register(chatgpt_operator)
    registry.register(chatgpt_web)
    from agent_mesh.registry.loader import load_optional_modules

    load_optional_modules(registry, context, shared_token_provider=shared_token_provider,
                          include_pipe=include_kompas_pipe)

    probe_lock = threading.Lock()
    custom_last_ok_at: str | None = None
    default_shared_mcp_probe = _SharedMcpHealthProbe()

    def _collect_shared_mcp_clients() -> list[Any]:
        clients: list[Any] = []
        seen_ids: set[int] = set()

        def _add_client(candidate: Any) -> None:
            if candidate is not None and id(candidate) not in seen_ids:
                seen_ids.add(id(candidate))
                clients.append(candidate)

        _add_client(adapter_client)
        _add_client(execution_client)
        hook_obj = gateway.contract_hook
        if hook_obj is not None:
            _add_client(getattr(hook_obj, "client", None))
            _add_client(getattr(hook_obj, "mcp_client", None))
            for reg_attr in ("_adapter_registry", "adapter_registry"):
                reg = getattr(hook_obj, reg_attr, None)
                if reg is not None:
                    _add_client(getattr(reg, "client", None))
                    _add_client(getattr(reg, "execution_client", None))
                    _add_client(getattr(getattr(reg, "execution", None), "client", None))
        return clients

    def _invalidate_health_cache_on_failure(_reason: str) -> None:
        default_shared_mcp_probe.invalidate()

    def _should_probe_shared_mcp() -> bool:
        raw_flag = (os.environ.get("ROUTER_HEALTH_PROBE_SHARED_MCP") or "").strip().lower()
        if raw_flag in {"0", "false", "no", "off"}:
            return False
        if raw_flag in {"1", "true", "yes", "on"}:
            return True
        if _collect_shared_mcp_clients():
            return True
        return any(
            (os.environ.get(name) or "").strip()
            for name in (
                "ROUTER_SHARED_MCP_HEALTH_URL",
                "ROUTER_SHARED_MCP_PORT",
                "ROUTER_SHARED_MCP_STATE_DIR",
                "ROUTER_SHARED_MCP_TOKEN_FILE",
                "ROUTER_V6_SHARED_MCP_TOKEN",
            )
        )

    for _client in _collect_shared_mcp_clients():
        _add_listener = getattr(_client, "add_failure_listener", None)
        if callable(_add_listener):
            _add_listener(_invalidate_health_cache_on_failure)

    def json_response(
        value: Any,
        status: int = 200,
        *,
        catalog_schema: bool = False,
        exposed_tools_schema: bool = False,
        catalog_index_schema: bool = False,
    ):
        public = redact_secrets(value)
        if (
            catalog_schema
            and isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and isinstance(public, dict)
            and isinstance(public.get("result"), dict)
        ):
            # These keys describe the trusted local catalog, not invocation data.
            for name in ("input_schema", "output_schema"):
                if name in value["result"]:
                    public["result"][name] = value["result"][name]
            if (
                isinstance(value["result"].get("structuredContent"), dict)
                and isinstance(public["result"].get("structuredContent"), dict)
            ):
                for name in ("input_schema", "output_schema"):
                    if name in value["result"]["structuredContent"]:
                        public["result"]["structuredContent"][name] = value["result"]["structuredContent"][name]
        if (
            exposed_tools_schema
            and isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and isinstance(value["result"].get("tools"), list)
            and isinstance(public, dict)
            and isinstance(public.get("result"), dict)
            and isinstance(public["result"].get("tools"), list)
        ):
            for orig_tool, pub_tool in zip(value["result"]["tools"], public["result"]["tools"]):
                if isinstance(orig_tool, dict) and isinstance(pub_tool, dict):
                    for schema_key in ("inputSchema", "outputSchema"):
                        if schema_key in orig_tool:
                            pub_tool[schema_key] = orig_tool[schema_key]
        if (
            catalog_index_schema
            and isinstance(value, dict)
            and isinstance(value.get("result"), dict)
            and isinstance(public, dict)
            and isinstance(public.get("result"), dict)
        ):
            def _restore_index_items(orig_obj: Any, pub_obj: Any) -> None:
                if not (isinstance(orig_obj, dict) and isinstance(pub_obj, dict)):
                    return
                orig_items = orig_obj.get("items")
                pub_items = pub_obj.get("items")
                if isinstance(orig_items, list) and isinstance(pub_items, list):
                    for orig_item, pub_item in zip(orig_items, pub_items):
                        if isinstance(orig_item, dict) and isinstance(pub_item, dict):
                            if "input_schema" in orig_item:
                                pub_item["input_schema"] = orig_item["input_schema"]

            _restore_index_items(value["result"], public["result"])
            _restore_index_items(
                value["result"].get("structuredContent"),
                public["result"].get("structuredContent"),
            )
            if (
                isinstance(value["result"].get("content"), list)
                and isinstance(public["result"].get("content"), list)
                and isinstance(value["result"].get("structuredContent"), dict)
            ):
                for orig_c, pub_c in zip(value["result"]["content"], public["result"]["content"]):
                    if isinstance(orig_c, dict) and isinstance(pub_c, dict) and orig_c.get("type") == "text":
                        pub_c["text"] = orig_c["text"]
        return status, {"Content-Type": "application/json"}, json.dumps(public).encode("utf-8")

    def health(method, path, headers, body):
        nonlocal custom_last_ok_at
        raw_snap = supervisor.health_snapshot()
        snapshot = dict(raw_snap) if isinstance(raw_snap, Mapping) else {}
        sup_state_raw = snapshot.get("state")
        sup_status_raw = snapshot.get("status")
        if not snapshot.get("pid"):
            snapshot.setdefault("status", "stopped_lazy")
        wp1_contract: dict[str, Any] | None = None
        if gateway.contract_hook is not None:
            wp1_contract = gateway.contract_hook.health_snapshot()
            snapshot["wp1_contract"] = wp1_contract

        query = parse_qs(urlsplit(path).query)
        force_probe = (query.get("force", [""])[0] or "").strip().lower() in {"1", "true", "yes"}

        if shared_mcp_health_probe is None and not _should_probe_shared_mcp():
            with probe_lock:
                skipped_last_ok = custom_last_ok_at
            probe_from_cache = True
            shared_mcp_info: dict[str, Any] = {
                "state": "SKIPPED",
                "latency_ms": None,
                "last_ok_at": skipped_last_ok,
            }
        elif shared_mcp_health_probe is not None:
            probe_from_cache = False
            t0 = time.monotonic()
            explicit_last_ok: Any = None
            try:
                raw_probe = shared_mcp_health_probe()
                latency_ms: float | None = round((time.monotonic() - t0) * 1000.0, 2)
                if isinstance(raw_probe, Mapping):
                    raw_s = raw_probe.get("state")
                    if isinstance(raw_s, str) and raw_s.strip():
                        norm_s = raw_s.strip().upper()
                        if norm_s in {"OK", "UP", "HEALTHY"}:
                            sm_state = "READY"
                        elif norm_s in {"READY", "WARMING", "DOWN", "SKIPPED"}:
                            sm_state = norm_s
                        elif norm_s in {"ERROR", "FAILED", "UNHEALTHY"}:
                            sm_state = "DOWN"
                        else:
                            sm_state = norm_s
                    elif raw_probe.get("ok") is True or str(raw_probe.get("status") or "").strip().lower() == "ok":
                        sm_state = "READY"
                    elif raw_probe.get("ok") is False:
                        sm_state = "DOWN"
                    else:
                        sm_state = "READY"
                    raw_lat = raw_probe.get("latency_ms")
                    if isinstance(raw_lat, (int, float)) and not isinstance(raw_lat, bool):
                        latency_ms = float(raw_lat)
                    explicit_last_ok = raw_probe.get("last_ok_at")
                else:
                    sm_state = "DOWN"
            except Exception:
                latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                sm_state = "DOWN"
            with probe_lock:
                if isinstance(explicit_last_ok, str) and explicit_last_ok:
                    custom_last_ok_at = explicit_last_ok
                elif sm_state == "READY":
                    custom_last_ok_at = datetime.now(timezone.utc).isoformat()
                last_ok_val = custom_last_ok_at
            shared_mcp_info = {
                "state": sm_state,
                "latency_ms": latency_ms,
                "last_ok_at": last_ok_val,
            }
        else:
            raw_default = default_shared_mcp_probe(force=force_probe, include_meta=True)
            probe_from_cache = bool(raw_default.pop("_from_cache", False))
            shared_mcp_info = raw_default

        shared_mcp_state = str(shared_mcp_info.get("state") or "DOWN").upper()
        if not probe_from_cache and shared_mcp_state in {"READY", "DOWN"}:
            cb_method = "mark_backend_up" if shared_mcp_state == "READY" else "mark_backend_down"
            for client in _collect_shared_mcp_clients():
                fn = getattr(client, cb_method, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass

        def _is_degraded(mapping: Any) -> bool:
            if not isinstance(mapping, Mapping):
                return False
            if mapping.get("degraded") is True:
                return True
            for key in ("state", "status"):
                val = mapping.get(key)
                if isinstance(val, str) and val.strip().upper() == "DEGRADED":
                    return True
            return False

        is_degraded = _is_degraded(
            {"state": sup_state_raw, "status": sup_status_raw, "degraded": snapshot.get("degraded")}
        ) or _is_degraded(wp1_contract)

        if shared_mcp_state == "DOWN":
            overall_state = "DOWN"
        elif shared_mcp_state == "WARMING":
            overall_state = "WARMING"
        elif is_degraded:
            overall_state = "DEGRADED"
        else:
            overall_state = "READY"

        snapshot["build_id"] = "R3.0"
        snapshot["state"] = overall_state
        backends = dict(snapshot.get("backends")) if isinstance(snapshot.get("backends"), Mapping) else {}
        backends["shared_mcp"] = shared_mcp_info
        snapshot["backends"] = backends
        http_status = 503 if overall_state == "DOWN" else 200
        return json_response(snapshot, status=http_status)

    def card(method, path, headers, body):
        return json_response(build_agent_card(host, port))

    def rpc_handler(method, path, headers, body):
        try:
            request = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeError):
            return json_response(_rpc_error(None, -32700, "Parse error"))
        if not isinstance(request, dict):
            return json_response(_rpc_error(None, -32600, "Invalid Request"))
        if "id" not in request:
            return 204, {}, b""
        headers = {key.lower(): value for key, value in headers.items()}
        rpc_method = request.get("method")
        req_path = path.split("?", 1)[0]
        try:
            context = dict(authorization=headers.get("authorization", ""),
                           hop_token=headers.get("x-router-bus-hop"),
                           root_conversation_id=headers.get("x-root-conversation-id"),
                           tool_call_id=headers.get("x-tool-call-id"))
            if req_path == "/mcp":
                result = mcp_server.handle_rpc(request, **context)
            elif (headers.get("a2a-version", "").strip() == "1.0"
                  and isinstance(rpc_method, str) and (rpc_method in _MESH_META_METHODS or rpc_method in _STAGE_CONTROL_METHODS)):
                result = gateway.handle_jsonrpc(request, **context)
            else:
                result = dispatch_a2a(request, headers.get("a2a-version", ""), gateway.handle_jsonrpc, **context)
        except Exception:
            result = _rpc_error(request.get("id"), -32603, "Internal error")
        if "id" not in request or result is None:
            return 204, {}, b""
        req_params = request.get("params")
        is_catalog_schema = isinstance(rpc_method, str) and (
            rpc_method in {"mesh.capability_schema", "mesh/capability_schema"}
            or (
                req_path == "/mcp"
                and rpc_method == "tools/call"
                and isinstance(req_params, dict)
                and req_params.get("name") in {"mesh.capability_schema", "mesh_capability_schema"}
            )
        )
        is_catalog_index = isinstance(rpc_method, str) and (
            rpc_method in {"mesh.catalog_index", "mesh/catalog_index"}
            or (
                req_path == "/mcp"
                and rpc_method == "tools/call"
                and isinstance(req_params, dict)
                and req_params.get("name") in {"mesh.catalog_index", "mesh_catalog_index"}
            )
        )
        is_exposed_tools = isinstance(rpc_method, str) and rpc_method in {
            "tools/list", "mesh.exposed_tools", "mesh/exposed_tools",
        }
        return json_response(
            result,
            catalog_schema=is_catalog_schema,
            exposed_tools_schema=is_exposed_tools,
            catalog_index_schema=is_catalog_index,
        )

    registry.register(McpAppModule(name="gateway", routes=[RouteSpec("GET", "/health")], handler=health))
    registry.register(McpAppModule(name="agent_card", routes=[RouteSpec("GET", "/.well-known/agent-card.json"),
                                                            RouteSpec("GET", "/agent-card.json")], handler=card))
    registry.register(McpAppModule(name="router_bus", routes=[RouteSpec("POST", "/mcp"),
                                                            RouteSpec("POST", "/"),
                                                            RouteSpec("POST", "/a2a/v1")], handler=rpc_handler))
    registry.register(
        McpAppModule(
            name="governance_reload",
            routes=[RouteSpec("POST", "/internal/governance/reload-policy", max_body_bytes=4096)],
            handler=gateway.handle_reload_policy_http,
            handle_notification_204=False,
        )
    )
    registry.register(
        McpAppModule(
            name="governance_commit_checks",
            routes=[RouteSpec("POST", "/internal/governance/commit-checks", max_body_bytes=32768)],
            handler=gateway.handle_commit_checks_http,
            handle_notification_204=False,
        )
    )

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        request_timeout_s = 10.0

        def handle_one_request(self) -> None:
            # A short-lived ACP worker may reset an idle HTTP/1.1 socket.
            # Propagate errors once a request has actually started.
            self.raw_requestline = b""
            try:
                super().handle_one_request()
            except (ConnectionResetError, ConnectionAbortedError):
                if self.raw_requestline:
                    raise
                self.close_connection = True

        def setup(self) -> None:
            self.request.settimeout(self.request_timeout_s)
            super().setup()

        def _send_empty_status(self, status: int, *, drain: bool = True) -> None:
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            if drain:
                self._drain_unread_body()

        def _drain_unread_body(self) -> None:
            # Closing a socket with unread input makes Windows send RST, so the
            # client loses the status. Discard a bounded part of the body first.
            try:
                remaining = min(int(self.headers.get("Content-Length") or 0), 65536)
                deadline = time.monotonic() + 0.5
                self.wfile.flush()
                while remaining > 0:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    self.connection.settimeout(left)
                    chunk = self.rfile.read1(remaining)
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except (OSError, ValueError):
                pass

        def _valid_peer_headers(self) -> bool:
            def loopback(value: str, origin: bool = False) -> bool:
                try:
                    parsed = urlsplit(value if origin else "//" + value)
                    if parsed.username or parsed.password or not parsed.hostname:
                        return False
                    if origin and (parsed.scheme not in {"http", "https"} or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
                        return False
                    if not origin and (parsed.path or parsed.query or parsed.fragment):
                        return False
                    _ = parsed.port
                    return parsed.hostname.lower() == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback
                except ValueError:
                    return False
            host_headers = self.headers.get_all("Host", [])
            if len(host_headers) != 1 or not loopback(host_headers[0]):
                return False
            if len(self.headers.get_all("Authorization", [])) > 1:
                return False
            if len(self.headers.get_all("X-Router-Bus-Hop", [])) > 1:
                return False
            origins = self.headers.get_all("Origin", [])
            if len(origins) > 1:
                return False
            origin = origins[0] if origins else None
            raw_path = urlsplit(self.path).path
            segments = raw_path.split("/")
            if ".." in segments or "." in segments or "\\" in raw_path:
                return False
            normalized_path = posixpath.normpath(raw_path)
            if normalized_path == "/api/gemini-web" or normalized_path.startswith("/api/gemini-web/"):
                return True
            return origin is None or loopback(origin, True)

        def _reject_unexpected_body(self) -> bool:
            if self.headers.get_all("Transfer-Encoding", []):
                self._send_empty_status(400)
                return True
            cl_headers = self.headers.get_all("Content-Length", [])
            if len(cl_headers) > 1:
                self._send_empty_status(400)
                return True
            if len(cl_headers) == 1:
                cl_val = cl_headers[0].strip()
                if not cl_val.isdigit() or int(cl_val) != 0:
                    self._send_empty_status(400)
                    return True
            return False

        def _write_ingress_response(self, status: int, resp_hdrs: dict[str, str], resp_body: bytes) -> bool:
            try:
                self.send_response(status)
                for key, value in resp_hdrs.items():
                    if key.lower() not in {"content-length", "transfer-encoding"}:
                        self.send_header(key, value)
                self.send_header("Content-Length", str(0 if status == 204 else len(resp_body)))
                self.end_headers()
                if status != 204 and resp_body:
                    self.wfile.write(resp_body)
                    self.wfile.flush()
                return True
            except (BrokenPipeError, ConnectionResetError, OSError):
                return False

        def _dispatch(self, body: bytes = b"") -> None:
            try:
                status, headers, response = registry.dispatch(self.command, self.path, dict(self.headers), body)
            except Exception:
                status, headers, response = json_response({"error": "internal_error"}, 500)
            if not self._write_ingress_response(status, headers, response):
                registry.delivery_failed(self.command, self.path, status, response)

        def do_GET(self) -> None:
            if not self._valid_peer_headers():
                self._send_empty_status(403)
                return
            if self._reject_unexpected_body():
                return
            self._dispatch()

        def do_OPTIONS(self) -> None:
            if not self._valid_peer_headers():
                self._send_empty_status(403)
                return
            if self._reject_unexpected_body():
                return
            self._dispatch()

        def do_POST(self) -> None:
            if not self._valid_peer_headers():
                self._send_empty_status(403)
                return
            resolved = registry.resolve("POST", self.path)
            if resolved is None:
                self._send_empty_status(404)
                return
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
                self._send_empty_status(400)
                return
            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._send_empty_status(411)
                return
            try:
                length = int(length_header)
            except ValueError:
                self._send_empty_status(400)
                return
            if length < 0:
                self._send_empty_status(400)
                return
            if length > resolved[1].max_body_bytes:
                self._send_empty_status(413)
                return
            deadline = time.monotonic() + self.request_timeout_s
            raw = bytearray()
            try:
                while len(raw) < length:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    self.connection.settimeout(remaining)
                    chunk = self.rfile.read1(min(length - len(raw), 65536))
                    if not chunk:
                        break
                    raw.extend(chunk)
                if time.monotonic() >= deadline:
                    raise TimeoutError
            except OSError:
                self.connection.settimeout(self.request_timeout_s)
                self._send_empty_status(408, drain=False)
                return
            self.connection.settimeout(self.request_timeout_s)
            if len(raw) != length:
                self._send_empty_status(400, drain=False)
                return
            self._dispatch(bytes(raw))

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    class RegistryHttpServer(ThreadingHTTPServer):
        def __init__(self, address, handler):
            self._handler_slots = threading.BoundedSemaphore(128)
            super().__init__(address, handler)

        def process_request(self, request, client_address):
            if not self._handler_slots.acquire(blocking=False):
                try:
                    request.settimeout(0.1)
                    request.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                except OSError:
                    pass
                finally:
                    self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._handler_slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._handler_slots.release()

        def server_close(self):
            try:
                super().server_close()
            finally:
                try:
                    gateway.shutdown_acp_dispatcher()
                finally:
                    try:
                        registry.shutdown()
                    finally:
                        try:
                            if adapter_client is not None:
                                adapter_client.close_all()
                            if execution_client is not None:
                                execution_client.close_all()
                        finally:
                            try:
                                if staging_store is not None:
                                    staging_store.close()
                            finally:
                                if lease is not None:
                                    lease.close()

    board_path = getattr(getattr(active_policy, "board", None), "db_path", None)
    lease = None
    if board_path is not None:
        lease = BoardLease(Path(board_path))
    try:
        server = RegistryHttpServer((host, port), _Handler)
    except BaseException:
        if lease is not None:
            lease.close()
        raise
    connect_host = "127.0.0.1" if host in {"0.0.0.0", "::", ""} else host
    gateway.gateway_url = f"http://{connect_host}:{int(server.server_address[1])}"
    server.app_registry = registry
    server.runtime_context = context
    server.gateway = gateway
    return server


def serve_a2a_gateway(
    supervisor: Any,
    *,
    host: str = "127.0.0.1",
    port: int = 4940,
    token_registry: ScopedTokenRegistry | None = None,
    repo_root: Path | None = None,
    state_dir: Path | None = None,
    shared_token_provider: Any = None,
    shared_mcp_health_probe: Callable[[], dict[str, Any]] | None = None,
) -> None:
    from agent_mesh.launch_policy import check_launch, pin_roots
    pin_roots()
    check_launch()
    server = create_a2a_http_server(
        supervisor,
        host=host,
        port=port,
        token_registry=token_registry,
        repo_root=repo_root,
        state_dir=state_dir,
        shared_token_provider=shared_token_provider,
        shared_mcp_health_probe=shared_mcp_health_probe,
        auto_issue_two_step_permits=(
            os.environ.get("ROUTER_AUTO_ISSUE_TWO_STEP_PERMITS", "1").strip().lower()
            not in {"0", "false", "no", "off"}
        ),
    )
    print(f"[MK4 A2A Gateway] listening on http://{host}:{port}")
    try:
        if os.environ.get("MESH_PS_PREWARM") == "1":
            from agent_mesh.permission_buffer import get_default_ast_buffer
            parser = get_default_ast_buffer()
            threading.Thread(target=parser.verify_equivalence, args=("git status", "git status"),
                             name="mesh-ps-prewarm", daemon=True).start()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
