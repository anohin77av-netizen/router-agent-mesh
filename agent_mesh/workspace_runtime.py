"""One explicit workspace/runtime selection; no store or scheduler of its own."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from typing import Mapping

BINDING_NAME = "workspace_binding.json"


@dataclass(frozen=True)
class RuntimePaths:
    workspace: Path
    state_dir: Path


def read_binding(state_dir: Path) -> dict | None:
    path = Path(state_dir) / BINDING_NAME
    if not path.exists():
        return None
    if path.stat().st_size > 8192:
        raise ValueError("runtime workspace binding is oversized")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if value.get("version") != 1 or not isinstance(value.get("workspace"), str):
            raise ValueError("unsupported runtime workspace binding")
        return value
    except (AttributeError, json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError("invalid runtime workspace binding") from exc


def check_binding(workspace: Path, state_dir: Path) -> None:
    binding = read_binding(state_dir)
    if binding and Path(binding["workspace"]).resolve() != workspace.resolve():
        raise ValueError("runtime is bound to a different workspace; choose its workspace or another --state-dir")


def resolve_runtime_paths(*, workspace=None, state_dir=None,
                          environ: Mapping[str, str] | None = None,
                          allow_missing_workspace: bool = False) -> RuntimePaths:
    env = os.environ if environ is None else environ
    selected_state = state_dir if state_dir is not None else env.get("MESH_STATE_DIR") or env.get("ROUTER_V6_STATE_DIR")
    selected_workspace = workspace if workspace is not None else env.get("MESH_WORKSPACE")
    if selected_workspace is None and selected_state is not None:
        binding = read_binding(Path(selected_state).expanduser().resolve())
        if binding:
            selected_workspace = binding["workspace"]
    ws = Path(selected_workspace or Path.cwd()).expanduser().resolve()
    if selected_state is None:
        if os.name == "nt":
            base = Path(env.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
        else:
            base = Path(env.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        workspace_key = hashlib.sha256(os.path.normcase(str(ws)).encode("utf-8")).hexdigest()[:24]
        selected_state = base / "router_agent_mesh/workspaces" / workspace_key
    state = Path(selected_state).expanduser().resolve()
    if state == ws or state.is_relative_to(ws):
        raise ValueError("runtime state must be outside the execution workspace")
    if not allow_missing_workspace and not ws.is_dir():
        raise ValueError("workspace must be an existing directory")
    check_binding(ws, state)
    return RuntimePaths(ws, state)


def bind_runtime(paths: RuntimePaths) -> None:
    """Only explicit initialization binds; conflicts never reset credentials."""
    from .runtime_config import _credential_init_lock
    from .bus_config import write_private_file
    with _credential_init_lock(paths.state_dir / ".workspace_binding.lock"):
        check_binding(paths.workspace, paths.state_dir)
        if read_binding(paths.state_dir) is None:
            # An existing unbound DB could belong elsewhere; preserve it instead
            # of silently assigning ownership during a convenience init.
            if (paths.state_dir / "tasks.sqlite3").exists():
                raise ValueError("existing unbound task store requires an explicit migration; init will not rebind it")
            write_private_file(paths.state_dir / BINDING_NAME,
                               json.dumps({"version": 1, "workspace": str(paths.workspace)}))


def require_initialized(paths: RuntimePaths) -> None:
    check_binding(paths.workspace, paths.state_dir)
    if not paths.state_dir.is_dir() or not (paths.state_dir / "tasks.sqlite3").is_file():
        raise ValueError("runtime task store is missing; run agent-mesh init with the same workspace/state-dir")


def execute_registered(paths: RuntimePaths, *, argv: list[str], cwd: Path,
                       task_id: str, owner: str, deadline_s: float,
                       provider: str = "direct"):
    from .execution import ExecutionManager
    from .task_service import TaskService
    from .runtime_config import is_leaf_context
    if is_leaf_context():
        raise PermissionError("leaf/observer context cannot dispatch another registered task")
    require_initialized(paths)
    allowed_roots: list[Path] = [paths.workspace]
    for raw_root in os.getenv("ADDITIONAL_PROJECT_ROOTS", "").split(os.pathsep):
        clean = raw_root.strip()
        if not clean:
            continue
        try:
            extra = Path(clean).resolve()
        except OSError:
            continue
        if extra.is_dir() and extra not in allowed_roots:
            allowed_roots.append(extra)
    if not cwd.is_dir() or not any(cwd.is_relative_to(root) for root in allowed_roots):
        raise ValueError("execution cwd must be inside the configured workspace")
    if provider not in {"direct", "qwen"}:
        raise ValueError("unsupported execution provider")
    supervisor = None
    if provider == "qwen":
        from .qwen_serve_supervisor import QwenServeSupervisor
        supervisor = QwenServeSupervisor(workspace=paths.workspace,
                                         state_path=paths.state_dir / "qwen_supervisor.json")
    manager = ExecutionManager(state_dir=paths.state_dir, workspace=paths.workspace,
                               provider=provider, supervisor=supervisor)
    service = TaskService(state_dir=paths.state_dir, workspace=paths.workspace,
                          execution_manager=manager)
    service.register_task(task_id, owner)
    if not service._book.claim_execution(task_id):
        raise ValueError("task was already dispatched; use a new task-id or inspect/reconcile it")
    attempt = service.prepare_attempt(task_id, requested_budget_s=deadline_s)
    try:
        if supervisor is not None:
            supervisor.start()
        result = manager.execute(argv=argv, cwd=cwd, deadline_s=attempt["effective_budget_s"],
                                 attempt=attempt,
                                 extra_env={"MESH_WORKSPACE": str(paths.workspace),
                                            "MESH_STATE_DIR": str(paths.state_dir),
                                            "MESH_ROLE": "worker", "MESH_LEAF": "1",
                                            "ROUTER_V6_DELEGATION_DEPTH": "1"},
                                 drop_env=["MESH_TOKEN_FILE", "ROUTER_V6_GATEWAY_TOKEN"],
                                 on_started=lambda pid, creation: service.note_execution_started(task_id, attempt, pid, creation))
        execution = dict(result.execution)
        # Store bounded output identity, not arbitrary child output or secrets.
        artifact = {"execution": execution,
                    "stdout_sha256": hashlib.sha256(result.stdout_bytes).hexdigest(),
                    "stderr_sha256": hashlib.sha256(result.stderr_bytes).hexdigest()}
        service.finish_task(task_id, state=execution.get("outcome") or "failed",
                            artifact=artifact, cli_exit=result.exit_code, envelope_valid=None)
        return result, service.get_task(task_id)
    except Exception:
        service.finish_task(task_id, state="failed", transport_status="error",
                            error_cause="registered execution failed; inspect attempt metadata")
        raise
    finally:
        if supervisor is not None:
            supervisor.stop()
