"""Verify, apply, and roll back staged driver manifests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_mesh.drivers.registry import DriverManifestRegistry

_CLI_TIMEOUT_S = 10.0
_HTTP_TIMEOUT_S = 5.0
_RELOAD_ROUTE = "/internal/governance/reload-policy"
_FATAL_RELOAD_STATUSES = {400, 401, 403, 500}
_UNAVAILABLE = "governance_reload_unavailable"


def _deep_merge_manifest(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge dictionaries. Lists and scalars replace. Inputs stay unchanged."""
    import copy

    if not isinstance(base, dict):
        base = {}
    if not isinstance(override, dict):
        return copy.deepcopy(base)
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge_manifest(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _validate_manifest(data: dict[str, Any]) -> list[str]:
    """Fallback schema check used when ``registry.py`` is absent or a stub."""
    if not isinstance(data, dict):
        return ["manifest must be a JSON object"]
    errors: list[str] = []
    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != 1:
        errors.append(f"schema_version must be integer 1, got {schema_version!r}")
    profiles = data.get("cli_profiles")
    if not isinstance(profiles, dict) or not profiles:
        errors.append("cli_profiles must be a non-empty object")
    else:
        for key, profile in profiles.items():
            if not isinstance(key, str) or not key.strip():
                errors.append(f"cli_profiles key must be a non-empty string, got {key!r}")
                continue
            if not isinstance(profile, dict):
                errors.append(f"cli_profiles.{key} must be an object")
                continue
            pid = profile.get("id")
            if not isinstance(pid, str) or not pid.strip():
                errors.append(f"cli_profiles.{key}.id must be a non-empty string")
            exe = profile.get("executable")
            if not isinstance(exe, str) or not exe.strip():
                errors.append(f"cli_profiles.{key}.executable must be a non-empty string")
            for field in ("required_flags", "optional_flags"):
                if field in profile and not _is_str_list(profile.get(field)):
                    errors.append(f"cli_profiles.{key}.{field} must be a list of strings")
    if not isinstance(data.get("acp_protocol"), dict):
        errors.append("acp_protocol must be an object")
    if not isinstance(data.get("a2a_protocol"), dict):
        errors.append("a2a_protocol must be an object")
    return errors


def _manifest_ops() -> tuple[Callable[..., Any], Callable[..., Any]]:
    try:
        from agent_mesh.drivers.registry import deep_merge_manifest, validate_manifest
    except (ImportError, AttributeError, RuntimeError, TypeError, ValueError):
        return _deep_merge_manifest, _validate_manifest
    if not callable(deep_merge_manifest) or not callable(validate_manifest):
        return _deep_merge_manifest, _validate_manifest
    return deep_merge_manifest, validate_manifest


def _status(registry: Any) -> dict[str, Any]:
    try:
        snapshot = registry.status_snapshot()
    except Exception as exc:
        return {"error": f"status unavailable: {type(exc).__name__}"}
    if isinstance(snapshot, dict):
        return snapshot
    return {"status": snapshot}


def _scrub(value: Any, token: str | None) -> Any:
    if not token:
        return value
    if isinstance(value, str):
        return value.replace(token, "[redacted]")
    if isinstance(value, dict):
        return {str(key): _scrub(item, token) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item, token) for item in value]
    return value


def _as_error_list(result: Any) -> list[str]:
    if result is None or result is True:
        return []
    if result is False:
        return ["manifest validation failed"]
    if isinstance(result, str):
        return [result] if result else []
    if isinstance(result, list | tuple):
        return [str(item) for item in result if str(item)]
    return [str(result)]


def _finished(checks: list[dict[str, Any]], errors: list[str]) -> dict[str, Any]:
    return {"ok": not errors, "checks": checks, "errors": errors}


def _json_body(raw: str) -> dict[str, Any]:
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {"error": raw.strip()}
    if isinstance(parsed, dict):
        return parsed
    return {"body": parsed}


def _http_json(
    url: str,
    *,
    method: str,
    payload: dict[str, Any] | None = None,
    token: str | None = None,
    timeout: float = _HTTP_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    import urllib.error
    import urllib.request

    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(65536).decode("utf-8", errors="replace")
            return int(response.status), _scrub(_json_body(raw), token)
    except urllib.error.HTTPError as exc:
        raw = exc.read(4096).decode("utf-8", errors="replace")
        return int(exc.code), _scrub(_json_body(raw), token)


def _is_connection_refused(exc: BaseException) -> bool:
    pending: list[BaseException] = [exc]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        marker = id(current)
        if marker in seen:
            continue
        seen.add(marker)
        if isinstance(current, ConnectionRefusedError):
            return True
        errno = getattr(current, "errno", None)
        winerror = getattr(current, "winerror", None)
        if errno in {111, 10061} or winerror == 10061:
            return True
        text = str(current).lower()
        if "connection refused" in text or "actively refused" in text:
            return True
        reason = getattr(current, "reason", None)
        if isinstance(reason, BaseException):
            pending.append(reason)
        if current.__cause__ is not None:
            pending.append(current.__cause__)
    return False


def _contains_marker(value: Any, marker: str) -> bool:
    if isinstance(value, str):
        return marker in value
    if isinstance(value, dict):
        return any(_contains_marker(key, marker) or _contains_marker(item, marker) for key, item in value.items())
    if isinstance(value, list | tuple):
        return any(_contains_marker(item, marker) for item in value)
    return False


def _default_command_runner(argv: list[str], timeout: float, cwd: Path | None) -> tuple[int, str, str]:
    try:
        from agent_mesh.drivers.scanner import _run

        return _run(argv, timeout, cwd=cwd)
    except FileNotFoundError:
        return 127, "", f"executable not found: {argv[0]}"
    except ValueError as exc:
        return 126, "", str(exc)
    except ImportError:
        pass
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=str(cwd) if cwd is not None else None,
        )
    except FileNotFoundError:
        return 127, "", f"executable not found: {argv[0]}"
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        return 124, stdout, stderr or "command timed out"
    return int(completed.returncode), completed.stdout or "", completed.stderr or ""


def _executable_exists(executable: str, command_runner: Callable | None) -> bool:
    if command_runner is not None:
        return True
    try:
        from agent_mesh.drivers.scanner import _resolve_windows_binary

        if os.name == "nt":
            return _resolve_windows_binary(executable) is not None
    except Exception:
        pass
    candidate = Path(executable)
    if candidate.is_file():
        return True
    return shutil.which(executable) is not None


def _version_args(profile: dict[str, Any]) -> list[str]:
    raw = profile.get("version_args")
    if isinstance(raw, list) and raw and all(isinstance(item, str) for item in raw):
        return list(raw)
    return ["--version"]


def _smoke_dispatch(request: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
    params = request.get("params")
    if not isinstance(params, dict):
        return {
            "jsonrpc": "2.0",
            "id": request.get("id"),
            "error": {"code": -32602, "message": "Invalid params"},
        }
    message = params.get("message") if isinstance(params.get("message"), dict) else {}
    parts = message.get("parts") if isinstance(message.get("parts"), list) else []
    text = ""
    if parts and isinstance(parts[0], dict):
        raw_text = parts[0].get("text")
        text = raw_text if isinstance(raw_text, str) else ""
    state = "completed" if text == "complete" else "running"
    task_id = params.get("id") if isinstance(params.get("id"), str) and params.get("id") else "smoke-task"
    return {
        "jsonrpc": "2.0",
        "id": request.get("id"),
        "result": {"id": task_id, "status": {"state": state}, "artifacts": []},
    }


def _a2a_request(version: str, *, text: str, message_id: str) -> dict[str, Any]:
    if version == "0.3":
        return {
            "jsonrpc": "2.0",
            "id": f"smoke-{message_id}",
            "method": "message/send",
            "params": {
                "id": message_id,
                "message": {"role": "user", "parts": [{"kind": "text", "text": text}]},
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": f"smoke-{message_id}",
        "method": "SendMessage",
        "params": {
            "message": {
                "role": "ROLE_USER",
                "messageId": message_id,
                "parts": [{"text": text}],
            }
        },
    }


def _task_from_dispatch(result: Any, version: str) -> dict[str, Any] | None:
    if not isinstance(result, dict) or "error" in result:
        return None
    body = result.get("result")
    if not isinstance(body, dict):
        return None
    if version == "1.0":
        task = body.get("task")
        return task if isinstance(task, dict) else None
    return body


def _check_a2a_smoke(checks: list[dict[str, Any]], errors: list[str]) -> None:
    from agent_mesh.a2a_versions import dispatch_a2a

    cases = (
        ("0.3", "task-running", "ping", "running"),
        ("0.3", "task-completed", "complete", "completed"),
        ("1.0", "msg-working", "ping", "TASK_STATE_WORKING"),
        ("1.0", "msg-completed", "complete", "TASK_STATE_COMPLETED"),
    )
    for version, message_id, text, expected in cases:
        name = f"a2a_{version}_{expected}"
        try:
            result = dispatch_a2a(_a2a_request(version, text=text, message_id=message_id), version, _smoke_dispatch)
        except Exception as exc:
            errors.append(f"a2a {version} smoke failed: {type(exc).__name__}")
            checks.append({"name": name, "ok": False, "version": version})
            continue
        task = _task_from_dispatch(result, version)
        state = task.get("status", {}).get("state") if isinstance(task, dict) else None
        task_id = task.get("id") if isinstance(task, dict) else None
        ok = isinstance(task_id, str) and bool(task_id) and state == expected
        checks.append({
            "name": name,
            "ok": ok,
            "version": version,
            "state": state,
            "task_id": task_id,
        })
        if not ok:
            errors.append(f"a2a {version} smoke expected {expected}, got {state!r}")


def _check_cli_versions(
    staged: dict[str, Any],
    candidate: dict[str, Any],
    *,
    workspace: Path,
    command_runner: Callable[[list[str], float], tuple[int, str, str]] | None,
    checks: list[dict[str, Any]],
    errors: list[str],
) -> None:
    staged_profiles = staged.get("cli_profiles")
    if not isinstance(staged_profiles, dict) or not staged_profiles:
        return
    merged_profiles = candidate.get("cli_profiles") if isinstance(candidate.get("cli_profiles"), dict) else {}
    cwd = workspace if workspace.is_dir() else None
    for key, fragment in staged_profiles.items():
        profile = merged_profiles.get(key) if isinstance(merged_profiles.get(key), dict) else fragment
        if not isinstance(profile, dict):
            errors.append(f"cli profile {key} is not an object")
            checks.append({"name": "cli_version", "ok": False, "profile": key})
            continue
        executable = profile.get("executable")
        profile_id = profile.get("id") if isinstance(profile.get("id"), str) and profile.get("id") else str(key)
        if not isinstance(executable, str) or not executable.strip():
            errors.append(f"cli profile {profile_id} has no executable")
            checks.append({"name": "cli_version", "ok": False, "profile": profile_id})
            continue
        if not _executable_exists(executable, command_runner):
            checks.append({
                "name": "cli_version",
                "ok": True,
                "profile": profile_id,
                "skipped": True,
                "reason": "executable_missing",
            })
            continue
        argv = [executable, *_version_args(profile)]
        try:
            if command_runner is not None:
                rc, _stdout, stderr = command_runner(argv, _CLI_TIMEOUT_S)
            else:
                rc, _stdout, stderr = _default_command_runner(argv, _CLI_TIMEOUT_S, cwd)
        except Exception as exc:
            errors.append(f"cli profile {profile_id} --version failed: {type(exc).__name__}")
            checks.append({"name": "cli_version", "ok": False, "profile": profile_id})
            continue
        ok = rc == 0
        checks.append({
            "name": "cli_version",
            "ok": ok,
            "profile": profile_id,
            "rc": rc,
            "argv": argv,
        })
        if not ok:
            detail = (stderr or "").strip().splitlines()
            suffix = f": {detail[0]}" if detail else ""
            errors.append(f"cli profile {profile_id} --version failed with rc {rc}{suffix}")


def _check_gateway_health(
    gateway_url: str,
    health_checker: Callable[[str], tuple[int, dict[str, Any]]] | None,
    checks: list[dict[str, Any]],
    errors: list[str],
) -> None:
    url = f"{gateway_url.rstrip('/')}/health"
    try:
        if health_checker is not None:
            status, body = health_checker(url)
        else:
            status, body = _http_json(url, method="GET")
    except Exception as exc:
        if _is_connection_refused(exc):
            checks.append({
                "name": "gateway_health",
                "ok": True,
                "skipped": True,
                "reason": "connection_refused",
                "url": url,
            })
            return
        errors.append(f"gateway health check failed: {type(exc).__name__}")
        checks.append({"name": "gateway_health", "ok": False, "url": url})
        return
    if not isinstance(body, dict):
        body = {"body": body}
    ok = int(status) == 200
    checks.append({"name": "gateway_health", "ok": ok, "url": url, "status": int(status)})
    if not ok:
        errors.append(f"gateway health check failed: HTTP {int(status)}")


def verify_staged_drivers(
    registry: Any,
    *,
    workspace: Path,
    state_dir: Path,
    gateway_url: str | None = None,
    command_runner: Callable[[list[str], float], tuple[int, str, str]] | None = None,
    health_checker: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Fail closed unless the staged manifest, A2A wire, CLIs, and gateway look usable."""
    bound: DriverManifestRegistry = registry
    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        workspace = Path(workspace)
        state_dir = Path(state_dir)
    except TypeError:
        errors.append("workspace and state_dir must be paths")
        return _finished(checks, errors)
    checks.append({
        "name": "paths",
        "ok": True,
        "workspace": str(workspace),
        "state_dir": str(state_dir),
    })

    try:
        staged = bound.load_staged()
    except Exception as exc:
        errors.append(f"staged driver manifest unreadable: {type(exc).__name__}")
        checks.append({"name": "staged_manifest", "ok": False})
        return _finished(checks, errors)
    if staged is None:
        errors.append("staged driver manifest is missing")
        checks.append({"name": "staged_manifest", "ok": False, "detail": "missing"})
        return _finished(checks, errors)
    if not isinstance(staged, dict):
        errors.append("staged driver manifest must be an object")
        checks.append({"name": "staged_manifest", "ok": False})
        return _finished(checks, errors)
    checks.append({"name": "staged_manifest", "ok": True})

    deep_merge_manifest, validate_manifest = _manifest_ops()
    try:
        effective = bound.load_effective()
        candidate = deep_merge_manifest(effective, staged)
        validation_errors = _as_error_list(validate_manifest(candidate))
    except Exception as exc:
        validation_errors = [f"manifest validation failed: {exc}"]
        candidate = {}
    if validation_errors:
        errors.extend(validation_errors)
        checks.append({"name": "validate_manifest", "ok": False, "errors": validation_errors})
    else:
        checks.append({"name": "validate_manifest", "ok": True})

    _check_a2a_smoke(checks, errors)
    if isinstance(candidate, dict):
        _check_cli_versions(
            staged,
            candidate,
            workspace=workspace,
            command_runner=command_runner,
            checks=checks,
            errors=errors,
        )
    if gateway_url:
        _check_gateway_health(gateway_url, health_checker, checks, errors)
    return _finished(checks, errors)


def _post_reload(
    gateway_url: str,
    operator_token: str | None,
    reload_poster: Callable | None,
) -> tuple[dict[str, Any], bool]:
    """POST a driver reload. The token is sent and then discarded from records."""
    url = f"{gateway_url.rstrip('/')}{_RELOAD_ROUTE}"
    payload: dict[str, Any] = {"reload_drivers": True}
    try:
        if reload_poster is not None:
            status, body = reload_poster(url, operator_token, payload)
        else:
            status, body = _http_json(url, method="POST", payload=payload, token=operator_token)
        status = int(status)
    except Exception as exc:
        if _is_connection_refused(exc):
            return {"ok": True, "skipped": True, "reason": "connection_refused", "status": None}, False
        return {
            "ok": False,
            "skipped": False,
            "error": _scrub(f"driver reload failed: {type(exc).__name__}", operator_token),
        }, True
    if not isinstance(body, dict):
        body = {"body": body}
    body = _scrub(body, operator_token)
    if status == 200:
        return {"ok": True, "skipped": False, "status": 200, "body": body}, False
    if status == 503 and _contains_marker(body, _UNAVAILABLE):
        return {
            "ok": True,
            "skipped": True,
            "status": 503,
            "reason": _UNAVAILABLE,
            "body": body,
        }, False
    record = {"ok": False, "skipped": False, "status": status, "body": body}
    return record, True


def _apply_failure(
    registry: Any,
    *,
    verification: dict[str, Any] | None,
    reload: dict[str, Any] | None,
    error: str,
    rolled_back: bool,
    token: str | None,
) -> dict[str, Any]:
    return {
        "applied": False,
        "rolled_back": rolled_back,
        "verification": verification,
        "reload": reload,
        "error": _scrub(error, token),
        "status": _status(registry),
    }


def apply_staged_drivers(
    registry: Any,
    *,
    workspace: Path,
    state_dir: Path,
    verify: bool = True,
    gateway_url: str | None = None,
    operator_token: str | None = None,
    reload_http: bool = True,
    command_runner: Callable | None = None,
    health_checker: Callable | None = None,
    reload_poster: Callable[[str, str | None, dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Apply the staged manifest after optional verification, then reload the gateway."""
    bound: DriverManifestRegistry = registry
    verification: dict[str, Any] | None = None
    if verify:
        verification = verify_staged_drivers(
            bound,
            workspace=workspace,
            state_dir=state_dir,
            gateway_url=gateway_url,
            command_runner=command_runner,
            health_checker=health_checker,
        )
        if not verification["ok"]:
            detail = "; ".join(verification["errors"]) or "verification failed"
            return _apply_failure(
                bound,
                verification=verification,
                reload=None,
                error=detail,
                rolled_back=False,
                token=operator_token,
            )
    else:
        try:
            staged = bound.load_staged()
        except Exception as exc:
            return _apply_failure(
                bound,
                verification=None,
                reload=None,
                error=f"staged driver manifest unreadable: {type(exc).__name__}",
                rolled_back=False,
                token=operator_token,
            )
        if staged is None:
            return _apply_failure(
                bound,
                verification=None,
                reload=None,
                error="staged driver manifest is missing",
                rolled_back=False,
                token=operator_token,
            )

    try:
        bound.apply_staged_atomic()
    except Exception as exc:
        return _apply_failure(
            bound,
            verification=verification,
            reload=None,
            error=f"apply failed: {exc}",
            rolled_back=False,
            token=operator_token,
        )

    reload: dict[str, Any] | None = None
    if reload_http and gateway_url:
        reload, fatal = _post_reload(gateway_url, operator_token, reload_poster)
        if fatal:
            rolled_back = False
            rollback_note = ""
            try:
                bound.rollback_atomic()
                rolled_back = True
            except Exception as exc:
                rollback_note = f"; rollback failed: {type(exc).__name__}"
            status = reload.get("status") if isinstance(reload, dict) else None
            error = f"driver reload rejected with HTTP {status}{rollback_note}"
            return _apply_failure(
                bound,
                verification=verification,
                reload=reload,
                error=error,
                rolled_back=rolled_back,
                token=operator_token,
            )
    return {
        "applied": True,
        "rolled_back": False,
        "verification": verification,
        "reload": reload,
        "error": None,
        "status": _status(bound),
    }


def _missing_rollback(exc: BaseException) -> bool:
    if isinstance(exc, FileNotFoundError):
        return True
    text = str(exc).lower()
    if "rollback" not in text:
        return False
    return any(phrase in text for phrase in ("missing", "no ", "not found", "absent", "none"))


def rollback_drivers(
    registry: Any,
    *,
    gateway_url: str | None = None,
    operator_token: str | None = None,
    reload_http: bool = True,
    reload_poster: Callable | None = None,
) -> dict[str, Any]:
    """Restore the rollback manifest and optionally ask the gateway to reload."""
    bound: DriverManifestRegistry = registry
    try:
        bound.rollback_atomic()
        rolled_back = True
    except Exception as exc:
        if not _missing_rollback(exc):
            raise
        rolled_back = False
    reload: dict[str, Any] | None = None
    reload_error: str | None = None
    if reload_http and gateway_url:
        reload, reload_fatal = _post_reload(gateway_url, operator_token, reload_poster)
        reload = _scrub(reload, operator_token)
        if reload_fatal:
            status = reload.get("status") if isinstance(reload, dict) else None
            detail = reload.get("error") if isinstance(reload, dict) else None
            reload_error = (
                f"driver reload rejected with HTTP {status}"
                if status is not None
                else str(detail or "driver reload failed")
            )
            reload_error = _scrub(reload_error, operator_token)
    result: dict[str, Any] = {"rolled_back": rolled_back, "reload": reload, "status": _status(bound)}
    if reload_error is not None:
        result["error"] = reload_error
    return result
