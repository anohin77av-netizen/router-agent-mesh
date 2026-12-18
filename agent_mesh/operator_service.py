"""Opt-in GUI commands over the canonical task service and gateway.

Only trusted startup supplies argv profiles. HTTP callers cannot supply commands,
paths, a gateway credential, or a different execution workspace.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import threading
import time
from typing import Any

from .a2a_mk4_gateway import MK4A2AGateway, owner_key_for_token
from .bus_config import ScopedTokenRegistry
from .task_service import TaskService


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _load_driver_symbol(name: str, submodule: str) -> Any:
    import importlib

    pkg = importlib.import_module('agent_mesh.drivers')
    attr = getattr(pkg, name, None)
    if attr is not None:
        return attr
    mod = importlib.import_module(f'agent_mesh.drivers.{submodule}')
    return getattr(mod, name)


@dataclass
class _Confirmation:
    actor: str
    request_id: str
    action: str
    payload: dict
    context: str
    expires: float
    result: dict | None = None
    in_flight: bool = False


class _OperatorGateway(MK4A2AGateway):
    def _invoke(self, task_id, argv, cwd, deadline_s, **kwargs):
        if self.gui_service._closing:
            raise PermissionError('operator service is closing')
        # Canonical claim_execution and on_started cancellation close the
        # remaining race; GUI does not implement an independent kill path.
        return super()._invoke(task_id, argv, cwd, deadline_s, **kwargs)


class GuiOperatorService:
    """Request-bound, expiring confirmation; no browser-supplied argv."""

    def __init__(self, *, workspace: Path, state_dir: Path, profiles: dict,
                 task_service: TaskService | None = None, confirmation_ttl_s: float = 30):
        self.workspace = Path(workspace).resolve()
        self.state_dir = Path(state_dir).resolve()
        if not 0 < confirmation_ttl_s <= 300:
            raise ValueError('confirmation TTL must be in (0, 300]')
        self.ttl = float(confirmation_ttl_s)
        self.profiles: dict[str, tuple[str, ...]] = {}
        for name, argv in profiles.items():
            if (not isinstance(name, str) or not name or len(name) > 80
                    or not isinstance(argv, (list, tuple)) or not argv
                    or not all(isinstance(x, str) and x and '\0' not in x for x in argv)):
                raise ValueError('invalid trusted operator profile')
            slots = [i for i, value in enumerate(argv) if '{prompt}' in value]
            if slots:
                code_flags = {'-c', '-command', '/c', '-encodedcommand', '-e', '--eval'}
                shell_names = {'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
                               'sh', 'bash', 'wscript', 'cscript'}
                if (any(argv[i] != '{prompt}' for i in slots)
                        or Path(argv[0]).name.lower() in shell_names
                        or any(x.lower() in code_flags for x in argv[:-1])):
                    raise ValueError('prompt slot must be a separate data argument, never interpreter code')
            self.profiles[name] = tuple(argv)
        self.task_service = task_service or TaskService(state_dir=self.state_dir, workspace=self.workspace)
        if self.task_service.workspace != self.workspace or self.task_service.state_dir != self.state_dir:
            raise ValueError('operator service runtime differs from GUI runtime')
        registry = ScopedTokenRegistry(tokens_by_role={r: secrets.token_urlsafe(32)
                                                       for r in ('operator', 'worker', 'observer')})
        self._gateway_token = registry.get_token_for_role('operator')
        self.owner_key = owner_key_for_token(self._gateway_token)
        self.gateway = _OperatorGateway(self.task_service.execution_manager, repo_root=self.workspace,
                                    token_registry=registry, task_service=self.task_service,
                                    state_dir=self.state_dir, allow_custom_argv=True)
        self.gateway.gui_service = self
        self._lock = threading.RLock()
        self._confirmations: dict[str, _Confirmation] = {}
        self._requests: dict[tuple[str, str], str] = {}
        self._threads: list[threading.Thread] = []
        self._owned_tasks: set[str] = set()
        self._acp_bindings: dict[str, Any] = {}
        self._closing = False

    def bind_acp_client(self, task_id: str, client: Any) -> None:
        """Trusted local binding for a live client's actual permission callbacks.

        This grants only permission-resolution capability for this exact task;
        it does not adopt the client's execution, cancellation or close lifecycle.
        """
        with self._lock:
            task = self.task_service.get_task(task_id)
            if (task is None or client.task_service is not self.task_service
                    or client.tools.task_service is not self.task_service
                    or not client.session_id
                    or client.tools.active_task_id not in (None, task_id)):
                raise PermissionError('ACP binding requires same canonical store and registered task/session')
            existing = self._acp_bindings.get(task_id)
            if existing is not None and existing is not client:
                raise PermissionError('task already bound to another ACP client')
            client.tools.set_turn_context(turn_id=client.active_turn_id, task_id=task_id,
                session_id=client.session_id, owner_key=task.get('owner_key'))
            self._acp_bindings[task_id] = client

    def _permission_owned(self, perm: dict) -> bool:
        if perm.get('owner_key') == self.owner_key:
            return True
        client = self._acp_bindings.get(perm.get('task_id'))
        if client is None:
            return False
        task = self.task_service.get_task(perm['task_id'])
        return bool(task and task.get('owner_key') == perm.get('owner_key')
            and client.task_service is self.task_service
            and client.session_id == perm.get('session_id')
            and client.tools.active_task_id == perm.get('task_id')
            and client.tools.active_turn_id == perm.get('turn_id'))

    def _task(self, task_id: str) -> dict:
        task = self.task_service.get_task(task_id)
        if task is None:
            raise KeyError('unknown task')
        if task.get('owner_key') != self.owner_key:
            raise PermissionError('task is not owned by this operator service')
        return task

    def _context(self, action: str, payload: dict) -> str:
        if action == 'start':
            if set(payload) - {'profile_id', 'prompt', 'budget_s'}:
                raise ValueError('browser argv/cwd and unknown start fields are forbidden')
            name = payload.get('profile_id')
            if not isinstance(name, str) or name not in self.profiles:
                raise ValueError('profile must be preconfigured at trusted startup')
            prompt = payload.get('prompt', '')
            if not isinstance(prompt, str) or len(prompt) > 4096 or '\0' in prompt:
                raise ValueError('invalid prompt')
            if prompt and not any('{prompt}' in x for x in self.profiles[name]):
                raise ValueError('this fixed profile does not accept prompts')
            budget = payload.get('budget_s', 120)
            if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not 0 < budget <= 3600:
                raise ValueError('budget must be in (0, 3600]')
            return _digest({'argv': self.profiles[name], 'runtime': str(self.workspace)})
        if action == 'cancel':
            if set(payload) != {'task_id'} or not isinstance(payload.get('task_id'), str):
                raise ValueError('cancel requires only task_id')
            if payload['task_id'] in self._acp_bindings:
                raise NotImplementedError('bound ACP client cancellation is not adopted by GUI')
            task = self._task(payload['task_id'])
            return _digest({k: task.get(k) for k in ('id', 'owner_key', 'status', 'outcome', 'attempt')})
        if action == 'resolve_permission':
            if set(payload) != {'permission_id', 'option_id'}:
                raise ValueError('permission requires permission_id and option_id')
            perm = self.task_service.get_permission(payload['permission_id'])
            if perm is None:
                raise KeyError('unknown permission')
            if not self._permission_owned(perm):
                raise PermissionError('permission is not owned by this operator service')
            if perm.get('status') != 'pending' or perm.get('expires_at', 0) <= time.time():
                raise PermissionError('permission is no longer pending')
            offered = {x.get('optionId'): x.get('kind') for x in perm.get('options') or []}
            if offered.get(payload['option_id']) not in {'allow_once', 'reject_once'}:
                raise ValueError('option must be an offered one-time decision')
            return _digest(perm)
        if action == 'drivers_scan':
            if set(payload) - {'no_acp'}:
                raise ValueError('browser argv, paths, and unknown drivers_scan fields are forbidden')
            if 'no_acp' in payload and not isinstance(payload['no_acp'], bool):
                raise ValueError('no_acp must be a boolean')
            return _digest({
                'action': 'drivers_scan',
                'workspace': str(self.workspace),
                'state_dir': str(self.state_dir),
                'no_acp': bool(payload.get('no_acp', False)),
            })
        if action == 'drivers_apply':
            if set(payload):
                raise ValueError('drivers_apply does not accept payload fields')
            staged_path = self.state_dir / 'drivers.staged.json'
            override_path = self.state_dir / 'drivers.override.json'
            staged_digest = (
                hashlib.sha256(staged_path.read_bytes()).hexdigest() if staged_path.is_file() else None
            )
            override_digest = (
                hashlib.sha256(override_path.read_bytes()).hexdigest() if override_path.is_file() else None
            )
            return _digest({
                'action': 'drivers_apply',
                'workspace': str(self.workspace),
                'state_dir': str(self.state_dir),
                'staged_sha256': staged_digest,
                'override_sha256': override_digest,
            })
        if action == 'board_post':
            if set(payload) - {'channel', 'summary', 'tags'}:
                raise ValueError('board_post accepts only channel, summary, and tags')
            summary = payload.get('summary')
            if not isinstance(summary, str) or not summary.strip() or len(summary) > 2048 or '\0' in summary:
                raise ValueError('summary must be a non-empty string <= 2048 chars')
            channel = str(payload.get('channel') or 'user:directives').strip()
            if not channel or len(channel) > 128 or '\0' in channel:
                raise ValueError('invalid channel')
            tags = payload.get('tags')
            if tags is not None and (not isinstance(tags, list) or not all(isinstance(t, str) and len(t) <= 48 for t in tags)):
                raise ValueError('tags must be a list of short strings')
            return _digest({'action': 'board_post', 'channel': channel, 'state_dir': str(self.state_dir)})
        if action == 'drivers_rollback':
            if set(payload):
                raise ValueError('drivers_rollback does not accept payload fields')
            rollback_path = self.state_dir / 'drivers.rollback.json'
            rollback_digest = (
                hashlib.sha256(rollback_path.read_bytes()).hexdigest() if rollback_path.is_file() else None
            )
            return _digest({
                'action': 'drivers_rollback',
                'workspace': str(self.workspace),
                'state_dir': str(self.state_dir),
                'rollback_sha256': rollback_digest,
            })
        raise ValueError('unsupported operator action')

    def prepare(self, actor: str, request_id: str, action: str, payload: dict) -> dict:
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise ValueError('request_id is required and bounded')
        if not isinstance(payload, dict):
            raise ValueError('payload must be an object')
        with self._lock:
            if self._closing:
                raise PermissionError('operator service is closing')
            context = self._context(action, payload)
            old_key = self._requests.get((actor, request_id))
            if old_key:
                old = self._confirmations[old_key]
                if old.action != action or _digest(old.payload) != _digest(payload):
                    raise PermissionError('request_id already bound to another action')
                if old.expires <= time.monotonic() or old.context != context:
                    raise PermissionError('confirmation expired or context changed')
                return {'confirmation': old_key, 'expires_in_s': old.expires-time.monotonic(),
                        'action': action, 'request_id': request_id, 'preview': old.payload}
            if len(self._confirmations) >= 1024:
                raise PermissionError('operator confirmation quota reached; restart session service')
            token = secrets.token_urlsafe(32)
            frozen = json.loads(json.dumps(payload))
            self._confirmations[token] = _Confirmation(actor, request_id, action, frozen, context,
                                                       time.monotonic()+self.ttl)
            self._requests[(actor, request_id)] = token
            return {'confirmation': token, 'expires_in_s': self.ttl, 'action': action,
                    'request_id': request_id, 'preview': frozen}

    def commit(self, actor: str, request_id: str, action: str, payload: dict, confirmation: str) -> dict:
        run_driver_unlocked = False
        with self._lock:
            if self._closing:
                raise PermissionError('operator service is closing')
            entry = self._confirmations.get(confirmation)
            if (entry is None or not hmac.compare_digest(entry.actor, actor)
                    or entry.request_id != request_id or entry.action != action
                    or _digest(entry.payload) != _digest(payload)):
                raise PermissionError('confirmation is not bound to this session/request/action')
            if entry.result is not None:
                return json.loads(json.dumps(entry.result))
            if entry.in_flight:
                raise PermissionError('operator action already in flight')
            if entry.expires <= time.monotonic() or entry.context != self._context(action, payload):
                raise PermissionError('confirmation expired or target context changed')
            if action == 'start':
                task_id = 'gui-' + _digest([actor, request_id])[:24]
                argv = [x.replace('{prompt}', payload.get('prompt', ''))
                        for x in self.profiles[payload['profile_id']]]
                self._owned_tasks.add(task_id)
                def run():
                    # Canonical gateway owns execution registration, attempts, cleanup
                    # and terminal outcome; no parallel GUI lifecycle implementation.
                    try:
                        response = self.gateway.handle_jsonrpc({'jsonrpc': '2.0', 'id': task_id,
                            'method': 'message/send', 'params': {'id': task_id, 'data': {
                                'skill': 'exec_argv', 'argv': argv, 'cwd': str(self.workspace),
                                'deadline_s': payload.get('budget_s', 120)}}},
                            authorization='Bearer '+self._gateway_token)
                        if 'error' in response:
                            raise RuntimeError('canonical gateway rejected launch')
                    except Exception:
                        if self.task_service.get_task(task_id) is None:
                            self.task_service.register_task(task_id, self.owner_key)
                        self.task_service.finish_task(task_id, state='failed',
                            transport_status='error', cli_exit=None, envelope_valid=False,
                            error_cause='GUI canonical dispatch failed', cleanup_verified=False)
                worker = threading.Thread(target=run, name='gui-canonical-'+task_id, daemon=True)
                self._threads.append(worker)
                worker.start()
                result = {'accepted': True, 'task_id': task_id}
            elif action == 'cancel':
                result = self.task_service.cancel_task(payload['task_id'], caller=self.owner_key)
            elif action == 'resolve_permission':
                permission = self.task_service.get_permission(payload['permission_id'])
                result = self.task_service.resolve_permission(payload['permission_id'],
                    decision=payload['option_id'], selected_option_id=payload['option_id'],
                    caller=permission['owner_key'])
            elif action == 'board_post':
                from .codex_message_board_mcp import CodexMessageBoard
                from .redaction import redact_secrets

                board = CodexMessageBoard(storage_path=self.state_dir / 'message_board.sqlite3')
                result = board.post(
                    channel=str(payload.get('channel') or 'user:directives').strip(),
                    sender=f'user:{actor[:24]}',
                    role='operator',
                    summary=str(redact_secrets(payload['summary'])).strip(),
                    tags=list(payload['tags']) if isinstance(payload.get('tags'), list) else ['user_directive'],
                    deduplicate=False,
                    ttl_s=86400.0,
                )
            elif action in {'drivers_scan', 'drivers_apply', 'drivers_rollback'}:
                entry.in_flight = True
                run_driver_unlocked = True
            else:
                raise ValueError('unsupported operator action')
            if not run_driver_unlocked:
                entry.result = json.loads(json.dumps(result, default=str))
                return json.loads(json.dumps(entry.result))

        try:
            result = self._execute_driver_action(action, payload)
        except Exception:
            with self._lock:
                entry.in_flight = False
            raise
        with self._lock:
            entry.in_flight = False
            entry.result = json.loads(json.dumps(result, default=str))
            return json.loads(json.dumps(entry.result))

    def _execute_driver_action(self, action: str, payload: dict) -> dict:
        from .events import redact_secrets

        DriverManifestRegistry = _load_driver_symbol('DriverManifestRegistry', 'registry')
        registry = DriverManifestRegistry(state_dir=self.state_dir)
        if action == 'drivers_scan':
            scan_drivers = _load_driver_symbol('scan_drivers', 'scanner')
            raw_result = scan_drivers(
                registry,
                workspace=self.workspace,
                state_dir=self.state_dir,
                probe_acp=not bool(payload.get('no_acp', False)),
                probe_a2a=False,
            )
        elif action == 'drivers_apply':
            apply_staged_drivers = _load_driver_symbol('apply_staged_drivers', 'applier')
            raw_result = apply_staged_drivers(
                registry,
                workspace=self.workspace,
                state_dir=self.state_dir,
                verify=True,
                reload_http=False,
            )
        elif action == 'drivers_rollback':
            rollback_drivers = _load_driver_symbol('rollback_drivers', 'applier')
            raw_result = rollback_drivers(registry, reload_http=False)
        else:
            raise ValueError('unsupported driver operator action')

        safe_result = redact_secrets(raw_result)
        normalized = json.loads(json.dumps(safe_result, default=str))
        if not isinstance(normalized, dict):
            normalized = {'result': normalized}
        return normalized

    def revoke(self, actor: str) -> None:
        with self._lock:
            for key, entry in list(self._confirmations.items()):
                if entry.actor == actor:
                    self._confirmations.pop(key)
                    self._requests.pop((actor, entry.request_id), None)

    def close(self) -> None:
        with self._lock:
            self._closing = True
        for task_id in tuple(self._owned_tasks):
            # Wait only for canonical task registration, never create a second
            # queued record (which would make gateway treat it as a duplicate).
            deadline = time.monotonic()+2
            while self.task_service.get_task(task_id) is None and time.monotonic() < deadline:
                time.sleep(0.01)
            task = self.task_service.get_task(task_id)
            if task and task.get('outcome') not in {'completed', 'failed', 'canceled'}:
                self.task_service.cancel_task(task_id, caller=self.owner_key)
        for worker in self._threads:
            worker.join(timeout=2)
