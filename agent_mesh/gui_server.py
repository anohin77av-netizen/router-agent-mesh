"""Local loopback-only HTTP server for Router Agent Mesh Read-Only Inspector (GUI-01).

Security & Architecture invariants:
- Binds strictly to loopback (`127.0.0.1`, `localhost`, `::1`); external bind attempts fail closed.
- Mandatory observer credential from explicit `--token-file`; rejects operator/worker tokens and
  never falls back to global/operator credentials.
- Exchanges observer token via `POST /gui/session` for a volatile, finite-TTL `HttpOnly; SameSite=Strict`
  cookie (`mesh_observer_sid`). Token never appears in URL, HTML, storage, stdout/stderr, or logs.
- Enforces `Host` allowlist and same-origin `Origin` validation; no `CORS: *`, no arbitrary proxy,
  no raw SQL, no arbitrary `artifact_path` file browser, and no task-mutating endpoints.
- Loads static assets strictly via `importlib.resources` from `agent_mesh/gui_assets` with strict CSP.
"""

from __future__ import annotations

from agent_mesh import __version__
from dataclasses import dataclass
import hashlib
import hmac
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from agent_mesh.bus_config import ScopedTokenRegistry
from agent_mesh.gui_viewmodel import (
    DEFAULT_PAGE_LIMIT,
    MeshGuiObserverReader,
    PaginationError,
)

COOKIE_NAME = "mesh_observer_sid"
OPERATOR_COOKIE_NAME = "mesh_operator_sid"
MAX_LOGIN_BODY_BYTES = 8192
SOCKET_TIMEOUT_S = 10.0
MAX_SNAPSHOT_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_SESSION_TTL_S = 1800.0
MAX_ACTIVE_SESSIONS = 64

ALLOWED_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

ALLOWED_STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/assets/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/assets/style.css": ("style.css", "text/css; charset=utf-8"),
}

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def validate_loopback_host(host: str) -> str:
    """Reject non-loopback bind hosts (`0.0.0.0`, LAN IPs, wildcards) before socket bind."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Параметр --host не может быть пустым")
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned == "localhost":
        return "127.0.0.1"
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"Недопустимый адрес --host={host!r}: разрешён только loopback (127.0.0.1, localhost, ::1)"
        ) from exc
    if not ip_obj.is_loopback or ip_obj.is_unspecified:
        raise ValueError(
            f"Внешний или wildcard bind запрещён (--host={host!r}); используйте 127.0.0.1 или ::1"
        )
    return str(ip_obj)


def validate_paths_isolation(
    *,
    workspace: Path,
    state_dir: Path,
    token_file: Path | None,
) -> tuple[Path, Path, Path]:
    """Validate workspace, state_dir, and mandatory token_file boundaries."""
    if token_file is None:
        raise ValueError(
            "Флаг --token-file обязателен для запуска GUI-01 (нет fallback к operator/global токенам)"
        )

    ws = Path(workspace).expanduser().resolve()
    st = Path(state_dir).expanduser().resolve()
    tf = Path(token_file).expanduser().resolve()

    if not ws.exists() or not ws.is_dir():
        raise ValueError(f"Каталог --workspace не существует: {ws}")
    if st == ws or st.is_relative_to(ws):
        raise ValueError("Каталог --state-dir должен находиться вне --workspace")
    if tf == ws or tf.is_relative_to(ws):
        raise ValueError("Файл токена --token-file должен находиться вне --workspace")
    if not tf.exists() or not tf.is_file():
        raise FileNotFoundError(f"Файл токена наблюдателя не найден: {tf}")

    return ws, st, tf


def load_observer_token(token_file: Path, *, state_dir: Path | None = None) -> str:
    """Load an observer-scoped credential from `--token-file`.

    Supported documented formats:
    1. Plain single-line observer token file (e.g., `<state_dir>/credentials/observer.token`),
       8..4096 ASCII printable non-whitespace characters, not starting with `{`.
    2. JSON file containing explicit `{"tokens": {"observer": "<token>"}}` or
       `{"observer_token": "<token>"}`.

    Never falls back to `operator` or `worker` tokens.
    """
    lower_name = token_file.name.lower()
    if lower_name in {"operator.token", "worker.token"}:
        raise PermissionError(
            f"Файл {token_file.name} не является токеном роли observer; используйте observer.token"
        )

    raw_bytes = token_file.read_bytes()
    if not raw_bytes:
        raise ValueError("Файл --token-file пуст")
    if len(raw_bytes) > 16384:
        raise ValueError("Файл --token-file превышает допустимый размер (16 KiB)")

    try:
        text = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Файл --token-file должен быть в кодировке UTF-8") from exc

    if not text:
        raise ValueError("Файл --token-file не содержит токена")

    token: str
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("Некорректный JSON в --token-file") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Ожидался JSON-объект в --token-file")
        obs_tok: Any = None
        if isinstance(parsed.get("tokens"), dict):
            obs_tok = parsed["tokens"].get("observer")
        elif "observer_token" in parsed:
            obs_tok = parsed.get("observer_token")
        if not isinstance(obs_tok, str) or not obs_tok.strip():
            raise PermissionError(
                "В JSON --token-file отсутствует ключ токена роли 'observer' (fallback к operator запрещён)"
            )
        token = obs_tok.strip()
    else:
        token = text

    if len(token) < 8 or len(token) > 4096:
        raise ValueError("Длина observer-токена должна быть от 8 до 4096 символов")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in token):
        raise ValueError("Observer-токен содержит недопустимые пробельные или управляющие символы")

    # If state_dir carries a gateway_tokens.json registry, verify token is NOT operator/worker.
    if state_dir is not None:
        reg_path = Path(state_dir).resolve() / "gateway_tokens.json"
        if reg_path.is_file():
            try:
                registry = ScopedTokenRegistry.load_from_disk(reg_path, create=False)
                principal = registry.authenticate(token)
            except Exception:
                principal = None
            if principal is not None and principal.role != "observer":
                raise PermissionError(
                    f"Переданный токен принадлежит роли '{principal.role}'; GUI-01 принимает только роль 'observer'"
                )

    return token


@dataclass
class _ObserverSession:
    session_id: str
    expires_monotonic: float


class VolatileObserverAuthStore:
    """In-memory volatile session store for GUI-01 observer authentication."""

    def __init__(self, *, expected_token: str, ttl_s: float = DEFAULT_SESSION_TTL_S) -> None:
        if not expected_token:
            raise ValueError("expected_token must be non-empty")
        if ttl_s <= 0 or ttl_s > 86400.0:
            raise ValueError("session_ttl_s must be in (0, 86400]")
        self._expected_bytes = expected_token.encode("utf-8")
        self.ttl_s = float(ttl_s)
        self._lock = threading.Lock()
        self._sessions: dict[str, _ObserverSession] = {}

    def _prune_locked(self, now_mono: float) -> None:
        expired = [sid for sid, sess in self._sessions.items() if sess.expires_monotonic <= now_mono]
        for sid in expired:
            self._sessions.pop(sid, None)
        while len(self._sessions) >= MAX_ACTIVE_SESSIONS:
            oldest_sid = min(self._sessions, key=lambda k: self._sessions[k].expires_monotonic)
            self._sessions.pop(oldest_sid, None)

    def authenticate_and_create_session(self, candidate_token: str) -> tuple[str, int] | None:
        if not isinstance(candidate_token, str) or not candidate_token:
            return None
        cand_bytes = candidate_token.encode("utf-8")
        if not hmac.compare_digest(cand_bytes, self._expected_bytes):
            return None
        now_mono = time.monotonic()
        sid = secrets.token_urlsafe(32)
        max_age = max(1, int(round(self.ttl_s)))
        with self._lock:
            self._prune_locked(now_mono)
            self._sessions[sid] = _ObserverSession(
                session_id=sid,
                expires_monotonic=now_mono + self.ttl_s,
            )
        return sid, max_age

    def verify_session(self, session_id: str | None) -> bool:
        if not session_id or not isinstance(session_id, str):
            return False
        now_mono = time.monotonic()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return False
            if sess.expires_monotonic <= now_mono:
                self._sessions.pop(session_id, None)
                return False
            return True

    def revoke_session(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)


def _load_packaged_asset(asset_filename: str) -> bytes:
    asset_ref = resources.files("agent_mesh").joinpath("gui_assets", asset_filename)
    return asset_ref.read_bytes()


def _has_traversal_attempt(raw_target: str) -> bool:
    path_part = raw_target.split("?", 1)[0]
    lower_raw = path_part.lower()
    if "\\" in path_part or "\x00" in path_part or "%00" in lower_raw:
        return True
    if "%2e" in lower_raw or "%2f" in lower_raw or "%5c" in lower_raw:
        return True
    unquoted = unquote(path_part)
    if "\\" in unquoted or ".." in unquoted.split("/"):
        return True
    return False


class _GuiHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        address_family: socket.AddressFamily,
        reader: MeshGuiObserverReader,
        auth_store: VolatileObserverAuthStore,
        is_https: bool = False,
        audit_hook: Callable[[str, str, int], None] | None = None,
        operator_service: Any = None,
        operator_auth_store: VolatileObserverAuthStore | None = None,
        state_dir: Path | None = None,
    ) -> None:
        self.address_family = address_family
        self.reader = reader
        self.state_dir = state_dir if state_dir is not None else reader.state_dir
        self.auth_store = auth_store
        self.is_https = is_https
        self.audit_hook = audit_hook
        self.operator_service = operator_service
        self.operator_auth_store = operator_auth_store
        self.operator_csrf_key = secrets.token_bytes(32)
        super().__init__(server_address, handler_cls)
        actual_port = int(self.server_address[1])
        self.bound_port = actual_port
        self.allowed_hosts = frozenset(
            {
                f"127.0.0.1:{actual_port}",
                f"localhost:{actual_port}",
                f"[::1]:{actual_port}",
            }
        )
        scheme = "https" if is_https else "http"
        self.allowed_origins = frozenset(f"{scheme}://{h}" for h in self.allowed_hosts)
        host_fmt = f"[{server_address[0]}]" if ":" in server_address[0] else server_address[0]
        self.base_url = f"{scheme}://{host_fmt}:{actual_port}/"


class _GuiRequestHandler(BaseHTTPRequestHandler):
    server: _GuiHttpServer
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self._body_consumed = False
        if self.connection is not None:
            self.connection.settimeout(SOCKET_TIMEOUT_S)

    def _drain_small_body_before_close(self) -> None:
        if getattr(self, "_body_consumed", False):
            return
        self._body_consumed = True
        self.close_connection = True
        raw_len = self.headers.get("Content-Length") if hasattr(self, "headers") and self.headers else None
        if raw_len is None:
            return
        try:
            cl = int(raw_len)
        except ValueError:
            return
        if 0 < cl <= MAX_LOGIN_BODY_BYTES:
            try:
                self.rfile.read(cl)
            except OSError:
                pass

    def _drain_nonblocking_after_flush(self) -> None:
        conn = getattr(self, "connection", None)
        if conn is None:
            return
        try:
            conn.setblocking(False)
            drained = 0
            while drained < 65536:
                chunk = conn.recv(16384)
                if not chunk:
                    break
                drained += len(chunk)
        except (BlockingIOError, InterruptedError, OSError):
            pass

    def log_message(self, format: str, *args: Any) -> None:
        # Never print raw query strings, headers, or tokens to stderr (MK7).
        return

    def _record_audit(self, status_code: int) -> None:
        if self.server.audit_hook is not None:
            clean_path = urlsplit(self.path).path
            self.server.audit_hook(self.command or "UNKNOWN", clean_path, status_code)

    def _apply_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_SNAPSHOT_RESPONSE_BYTES:
            err_body = json.dumps(
                {
                    "error": "RESPONSE_LIMIT_EXCEEDED",
                    "message": f"Размер ответа превышает установленный лимит ({MAX_SNAPSHOT_RESPONSE_BYTES} байт); сузьте limit/фильтр",
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            self._apply_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            self.wfile.write(err_body)
            self._record_audit(int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE))
            return

        self._drain_small_body_before_close()
        self.close_connection = True
        self.send_response(status)
        self._apply_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)
        self.wfile.flush()
        self._drain_nonblocking_after_flush()
        self._record_audit(status)

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.close_connection = True
        self.send_response(status)
        self._apply_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()
        self._record_audit(status)

    def _check_host_and_origin(self, *, require_origin: bool) -> bool:
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if host_hdr not in self.server.allowed_hosts:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "FORBIDDEN_HOST",
                    "message": "Заголовок Host не входит в локальный allowlist сервера",
                },
            )
            return False

        origin_hdr = self.headers.get("Origin")
        if origin_hdr is not None:
            if origin_hdr.strip().lower() not in self.server.allowed_origins:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "error": "FORBIDDEN_ORIGIN",
                        "message": "Запрос со стороннего Origin отклонён (same-origin only)",
                    },
                )
                return False
        elif require_origin:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "ORIGIN_REQUIRED",
                    "message": "Для этой операции обязателен заголовок Origin (same-origin)",
                },
            )
            return False
        return True

    def _extract_session_cookie(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel is not None else None

    def _require_observer_session(self) -> str | None:
        sid = self._extract_session_cookie()
        if not self.server.auth_store.verify_session(sid):
            operator_sid = self._operator_sid()
            if self._operator_authorized(operator_sid):
                return operator_sid
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "error": "UNAUTHORIZED",
                    "message": "Требуется вход с observer-токеном (сессия отсутствует или истекла)",
                },
            )
            return None
        return sid

    def _operator_sid(self) -> str | None:
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        value = cookies.get(OPERATOR_COOKIE_NAME)
        return value.value if value else None

    def _operator_authorized(self, sid: str | None) -> bool:
        store = self.server.operator_auth_store
        return bool(store is not None and store.verify_session(sid))

    def _operator_csrf(self, sid: str) -> str:
        return hmac.new(self.server.operator_csrf_key, sid.encode(), hashlib.sha256).hexdigest()

    def _handle_operator_post(self, route: str) -> None:
        service = self.server.operator_service
        if service is None:
            self._reject_mutating_method()
            return
        if not self._check_host_and_origin(require_origin=True):
            return
        sid = self._operator_sid()
        if route != "/gui/operator/session":
            if not self._operator_authorized(sid):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "OPERATOR_REQUIRED"})
                return
            if not hmac.compare_digest(self.headers.get("X-Mesh-CSRF", ""), self._operator_csrf(sid)):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF_REQUIRED"})
                return
        if (self.headers.get("Content-Type") or "").split(";", 1)[0].lower() != "application/json":
            self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "JSON_REQUIRED"})
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= length <= MAX_LOGIN_BODY_BYTES:
                raise ValueError("invalid body length")
            body = json.loads(self.rfile.read(length))
            self._body_consumed = True
            if not isinstance(body, dict):
                raise ValueError("body must be object")
            if route == "/gui/operator/session":
                token = body.get("token")
                created = self.server.operator_auth_store.authenticate_and_create_session(token)
                if created is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "INVALID_OPERATOR_CREDENTIAL"})
                    return
                new_sid, age = created
                cookie = self._format_cookie_header(new_sid, age).replace(COOKIE_NAME+"=", OPERATOR_COOKIE_NAME+"=", 1)
                self._send_json(HTTPStatus.OK, {"authenticated": True, "role": "operator",
                    "csrf": self._operator_csrf(new_sid)}, extra_headers=[("Set-Cookie", cookie)])
                return
            if route == "/gui/operator/logout":
                self.server.operator_auth_store.revoke_session(sid)
                service.revoke(sid)
                cookie = self._format_cookie_header("", 0).replace(COOKIE_NAME+"=", OPERATOR_COOKIE_NAME+"=", 1)
                self._send_json(HTTPStatus.OK, {"authenticated": False}, extra_headers=[("Set-Cookie", cookie)])
                return
            if set(body) - {"request_id", "action", "payload", "confirmation"}:
                raise ValueError("unknown operator envelope fields")
            if route == "/gui/operator/prepare":
                result = service.prepare(sid, body.get("request_id"), body.get("action"), body.get("payload"))
            elif route == "/gui/operator/commit":
                result = service.commit(sid, body.get("request_id"), body.get("action"), body.get("payload"), body.get("confirmation"))
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "UNKNOWN_OPERATOR_ACTION"})
                return
            self._send_json(HTTPStatus.OK, result)
        except PermissionError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "STALE_OR_FORBIDDEN_ACTION"})
        except KeyError:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "UNKNOWN_TARGET"})
        except (ValueError, TypeError, UnicodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_OPERATOR_REQUEST"})
        except Exception:
            self._send_json(HTTPStatus.CONFLICT, {"error": "CANONICAL_OPERATION_REJECTED"})

    def _format_cookie_header(self, sid_value: str, max_age: int) -> str:
        parts = [
            f"{COOKIE_NAME}={sid_value}",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/gui",
            f"Max-Age={max_age}",
        ]
        if self.server.is_https:
            parts.append("Secure")
        return "; ".join(parts)

    def do_GET(self) -> None:
        try:
            self._handle_get()
        except socket.timeout:
            return
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "INTERNAL_ERROR", "message": "Внутренняя ошибка сервера наблюдения"},
            )

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except socket.timeout:
            return
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "INTERNAL_ERROR", "message": "Внутренняя ошибка сервера наблюдения"},
            )

    def do_PUT(self) -> None:
        self._reject_mutating_method()

    def do_DELETE(self) -> None:
        self._reject_mutating_method()

    def do_PATCH(self) -> None:
        self._reject_mutating_method()

    def do_OPTIONS(self) -> None:
        self._reject_mutating_method()

    def _reject_mutating_method(self) -> None:
        if not self._check_host_and_origin(require_origin=False):
            return
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {
                "error": "METHOD_NOT_ALLOWED",
                "message": "GUI-01 работает строго в режиме чтения (read-only observer); мутирующие операции запрещены",
            },
            extra_headers=[("Allow", "GET, POST")],
        )

    def _handle_get(self) -> None:
        if _has_traversal_attempt(self.path):
            if not self._check_host_and_origin(require_origin=False):
                return
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "PATH_TRAVERSAL_DENIED", "message": "Недопустимый путь запроса"},
            )
            return

        if not self._check_host_and_origin(require_origin=False):
            return

        parsed = urlsplit(self.path)
        route = parsed.path

        if route == "/favicon.ico":
            self._send_bytes(HTTPStatus.NO_CONTENT, "image/x-icon", b"")
            return

        if route in ALLOWED_STATIC_ASSETS:
            filename, mime_type = ALLOWED_STATIC_ASSETS[route]
            try:
                content = _load_packaged_asset(filename)
            except FileNotFoundError:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "ASSET_MISSING", "message": "Локальный ресурс интерфейса не найден в пакете"},
                )
                return
            self._send_bytes(HTTPStatus.OK, mime_type, content)
            return

        if route == "/gui/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "agent-mesh-gui",
                    "version": __version__,
                    "auth_required": True,
                },
            )
            return

        if route == "/gui/session/status":
            sid = self._extract_session_cookie()
            is_auth = self.server.auth_store.verify_session(sid)
            operator_sid = self._operator_sid()
            if self._operator_authorized(operator_sid):
                self._send_json(HTTPStatus.OK, {"authenticated": True, "role": "operator",
                    "csrf": self._operator_csrf(operator_sid)})
                return
            self._send_json(
                HTTPStatus.OK,
                {"authenticated": is_auth, "role": "observer" if is_auth else None},
            )
            return

        if route == "/gui/operator/status":
            sid = self._operator_sid()
            authorized = self._operator_authorized(sid)
            self._send_json(HTTPStatus.OK, {"enabled": self.server.operator_service is not None,
                "authenticated": authorized, "role": "operator" if authorized else None,
                "csrf": self._operator_csrf(sid) if authorized else None,
                "profiles": sorted(self.server.operator_service.profiles) if authorized else []})
            return

        if route.startswith("/gui/api/"):
            if self._require_observer_session() is None:
                return
            self._handle_authenticated_api_get(route, parse_qs(parsed.query, keep_blank_values=False))
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": "NOT_FOUND", "message": "Маршрут не найден"},
        )

    def _handle_authenticated_api_get(self, route: str, query: dict[str, list[str]]) -> None:
        def _first(name: str) -> str | None:
            vals = query.get(name)
            return vals[0] if vals else None

        if route == "/gui/api/snapshot":
            try:
                snapshot = self.server.reader.build_snapshot(
                    status_filter=_first("status"),
                    outcome_filter=_first("outcome"),
                    cleanup_filter=_first("cleanup_state"),
                    agent_filter=_first("agent"),
                    context_filter=_first("context"),
                    task_query=_first("q"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                    offset=_first("offset") if _first("offset") is not None else 0,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_PAGINATION", "message": str(exc)},
                )
                return
            self._send_json(HTTPStatus.OK, snapshot)
            return

        if route.startswith("/gui/api/tasks/"):
            task_id = unquote(route[len("/gui/api/tasks/") :])
            if not task_id or "/" in task_id or len(task_id) > 256:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_TASK_ID", "message": "Некорректный идентификатор задачи"},
                )
                return
            task, meta = self.server.reader.get_task_detail(task_id)
            if meta["source"].get("status") in {"schema_unknown", "read_error"}:
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {
                        "error": meta["source"].get("error_code") or "SOURCE_UNAVAILABLE",
                        "message": meta["source"].get("message"),
                        "source": meta["source"],
                        "sequence": meta["sequence"],
                        "observed_at": meta["observed_at"],
                    },
                )
                return
            if task is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": "TASK_NOT_FOUND",
                        "message": f"Задача '{task_id}' не найдена в текущем state_dir",
                        "sequence": meta["sequence"],
                        "observed_at": meta["observed_at"],
                    },
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "task": task,
                    "sequence": meta["sequence"],
                    "observed_at": meta["observed_at"],
                },
            )
            return

        if route == "/gui/api/events":
            try:
                events_resp = self.server.reader.read_events_page(
                    after_seq=_first("after_seq") or 0,  # type: ignore[arg-type]
                    after_id=_first("after_id"),
                    task_id=_first("task_id"),
                    session_id=_first("session_id"),
                    provenance=_first("provenance"),
                    producer=_first("producer"),
                    kind=_first("kind"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_CURSOR_OR_LIMIT", "message": str(exc)},
                )
                return
            self._send_json(HTTPStatus.OK, events_resp)
            return

        if route == "/gui/api/tasks":
            try:
                snapshot = self.server.reader.build_snapshot(
                    status_filter=_first("status"),
                    outcome_filter=_first("outcome"),
                    cleanup_filter=_first("cleanup_state"),
                    agent_filter=_first("agent"),
                    context_filter=_first("context"),
                    task_query=_first("q"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                    offset=_first("offset") if _first("offset") is not None else 0,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_PAGINATION", "message": str(exc)},
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "tasks": snapshot.get("tasks", []),
                    "pagination": snapshot.get("pagination", {}),
                    "summary_counts": snapshot.get("summary_counts", {}),
                    "observed_at": snapshot.get("observed_at"),
                },
            )
            return

        if route == "/gui/api/permissions":
            try:
                perms = self.server.reader.read_permissions_page(
                    status=_first("status"),
                    task_id=_first("task_id"),
                    session_id=_first("session_id"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                    offset=_first("offset") if _first("offset") is not None else 0,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_PAGINATION", "message": str(exc)},
                )
                return
            self._send_json(HTTPStatus.OK, perms)
            return

        if route == "/gui/api/sessions":
            snapshot = self.server.reader.build_snapshot()
            self._send_json(HTTPStatus.OK, snapshot.get("sessions", {}))
            return

        if route == "/gui/api/leases":
            try:
                leases = self.server.reader.read_leases_page(
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                    offset=_first("offset") if _first("offset") is not None else 0,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_PAGINATION", "message": str(exc)},
                )
                return
            self._send_json(HTTPStatus.OK, leases)
            return

        if route == "/gui/api/memory/summary":
            try:
                mem = self.server.reader.read_memory_summary(
                    scope=_first("scope"),
                    search=_first("q"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                    offset=_first("offset") if _first("offset") is not None else 0,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_PAGINATION", "message": str(exc)},
                )
                return
            self._send_json(HTTPStatus.OK, mem)
            return

        if route == "/gui/api/inbox":
            try:
                inbox = self.server.reader.read_inbox_summary(
                    channel=_first("channel"),
                    recipient=_first("recipient"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "INVALID_PAGINATION", "message": str(exc)},
                )
                return
            self._send_json(HTTPStatus.OK, inbox)
            return

        if route == "/gui/api/pool":
            pool_data = self.server.reader.read_pool_observation()
            self._send_json(HTTPStatus.OK, pool_data)
            return

        if route == "/gui/api/board":
            try:
                board_data = self.server.reader.read_board_feed(
                    channel=_first("channel"),
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_PAGINATION", "message": str(exc)})
                return
            self._send_json(HTTPStatus.OK, board_data)
            return

        if route == "/gui/api/forum":
            try:
                forum_data = self.server.reader.read_forum_overview(
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_PAGINATION", "message": str(exc)})
                return
            self._send_json(HTTPStatus.OK, forum_data)
            return

        if route == "/gui/api/stage-kits":
            try:
                kits_data = self.server.reader.read_stage_kits(
                    limit=_first("limit") if _first("limit") is not None else DEFAULT_PAGE_LIMIT,  # type: ignore[arg-type]
                )
            except PaginationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_PAGINATION", "message": str(exc)})
                return
            self._send_json(HTTPStatus.OK, kits_data)
            return

        if route == "/gui/api/worktrees":
            wt_data = self.server.reader.read_worktree_diffs()
            self._send_json(HTTPStatus.OK, wt_data)
            return

        if route == "/gui/api/drivers":
            from agent_mesh.gui_viewmodel import sanitize_for_observer

            extra_secrets = tuple(getattr(self.server.reader, "_extra_secrets", ()) or ())
            try:
                try:
                    from agent_mesh.drivers import DriverManifestRegistry
                except ImportError:
                    from agent_mesh.drivers.registry import DriverManifestRegistry

                snapshot = DriverManifestRegistry(state_dir=self.server.state_dir).status_snapshot()
            except ImportError:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "supported": False,
                        "error": "DRIVERS_UNAVAILABLE",
                        "message": "Модуль драйверов не установлен",
                        "effective_cli_versions": {},
                        "has_override": False,
                        "has_staged": False,
                        "has_rollback": False,
                        "last_scan": None,
                    },
                )
                return
            except (ValueError, TypeError, OSError) as exc:
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {
                        "error": "DRIVERS_READ_ERROR",
                        "message": sanitize_for_observer(str(exc), extra_secrets=extra_secrets),
                    },
                )
                return

            sanitized = sanitize_for_observer(snapshot, extra_secrets=extra_secrets)
            if not isinstance(sanitized, dict):
                sanitized = {"status": sanitized}
            self._send_json(HTTPStatus.OK, sanitized)
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": "API_ROUTE_NOT_FOUND", "message": "Запрошенный endpoint наблюдения не существует"},
        )

    def _handle_post(self) -> None:
        if _has_traversal_attempt(self.path):
            if not self._check_host_and_origin(require_origin=False):
                return
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "PATH_TRAVERSAL_DENIED", "message": "Недопустимый путь запроса"},
            )
            return

        route = urlsplit(self.path).path
        if route.startswith("/gui/operator/"):
            self._handle_operator_post(route)
            return
        if route not in {"/gui/session", "/gui/logout"}:
            self._reject_mutating_method()
            return

        if not self._check_host_and_origin(require_origin=True):
            return

        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self._send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "UNSUPPORTED_MEDIA_TYPE", "message": "Ожидается Content-Type: application/json"},
            )
            return

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(
                HTTPStatus.LENGTH_REQUIRED,
                {"error": "LENGTH_REQUIRED", "message": "Заголовок Content-Length обязателен"},
            )
            return
        try:
            body_len = int(raw_len)
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_CONTENT_LENGTH", "message": "Некорректный заголовок Content-Length"},
            )
            return

        if body_len < 0:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_CONTENT_LENGTH", "message": "Отрицательный Content-Length"},
            )
            return
        if body_len > MAX_LOGIN_BODY_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {
                    "error": "LOGIN_BODY_TOO_LARGE",
                    "message": f"Тело запроса превышает лимит {MAX_LOGIN_BODY_BYTES} байт",
                },
            )
            return

        raw_body = self.rfile.read(body_len) if body_len > 0 else b"{}"
        self._body_consumed = True
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_JSON", "message": "Тело запроса должно быть валидным JSON"},
            )
            return

        if not isinstance(payload, dict):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_JSON_OBJECT", "message": "Ожидался JSON-объект"},
            )
            return

        if route == "/gui/session":
            candidate = payload.get("token")
            if not isinstance(candidate, str) or not candidate.strip():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "UNAUTHORIZED", "message": "Токен наблюдателя не указан"},
                )
                return
            created = self.server.auth_store.authenticate_and_create_session(candidate.strip())
            if created is None:
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "UNAUTHORIZED", "message": "Неверный токен наблюдателя"},
                )
                return
            sid, max_age = created
            cookie_hdr = self._format_cookie_header(sid, max_age)
            self._send_json(
                HTTPStatus.OK,
                {"authenticated": True, "role": "observer", "ttl_s": max_age},
                extra_headers=[("Set-Cookie", cookie_hdr)],
            )
            return

        # route == "/gui/logout"
        sid = self._require_observer_session()
        if sid is None:
            return
        self.server.auth_store.revoke_session(sid)
        clear_hdr = self._format_cookie_header("", 0)
        self._send_json(
            HTTPStatus.OK,
            {"authenticated": False},
            extra_headers=[("Set-Cookie", clear_hdr)],
        )


class MeshGuiServerHandle:
    """Lifecycle wrapper around the loopback `ThreadingHTTPServer`."""

    def __init__(
        self,
        *,
        workspace: Path,
        state_dir: Path,
        token_file: Path,
        host: str = "127.0.0.1",
        port: int = 0,
        session_ttl_s: float = DEFAULT_SESSION_TTL_S,
        audit_hook: Callable[[str, str, int], None] | None = None,
        enable_operator: bool = False,
        operator_token_file: Path | None = None,
        operator_profiles: dict | None = None,
        operator_service: Any = None,
    ) -> None:
        ws, st, tf = validate_paths_isolation(
            workspace=workspace,
            state_dir=state_dir,
            token_file=token_file,
        )
        bind_ip = validate_loopback_host(host)
        if not isinstance(port, int) or port < 0 or port > 65535:
            raise ValueError(f"Недопустимый порт --port={port}: ожидается 0..65535")

        observer_token = load_observer_token(tf, state_dir=st)
        operator_token = None
        if enable_operator:
            from .runtime_config import is_leaf_context
            from .operator_service import GuiOperatorService
            if is_leaf_context():
                raise PermissionError("Leaf CLI cannot host an operator endpoint")
            if operator_token_file is None:
                raise ValueError("explicit operator_token_file is required")
            _, _, op_path = validate_paths_isolation(workspace=ws, state_dir=st, token_file=operator_token_file)
            if op_path.name.lower() != "operator.token":
                raise PermissionError("GUI-02 requires explicit operator.token")
            if op_path.stat().st_size > 16384:
                raise ValueError("operator credential file is too large")
            operator_token = op_path.read_text(encoding="utf-8").strip()
            if (not 8 <= len(operator_token) <= 4096 or any(ord(c) <= 32 or ord(c) == 127 for c in operator_token)
                    or hmac.compare_digest(observer_token, operator_token)):
                raise PermissionError("operator credential must be distinct and valid")
            registry_path = st / "gateway_tokens.json"
            if registry_path.is_file():
                principal = ScopedTokenRegistry.load_from_disk(registry_path, create=False).authenticate(operator_token)
                if principal is None or principal.role != "operator":
                    raise PermissionError("credential registry does not authorize operator role")
            self._owns_operator_service = operator_service is None
            operator_service = operator_service or GuiOperatorService(workspace=ws, state_dir=st,
                                                                       profiles=operator_profiles or {})
            if (operator_service.workspace != ws or operator_service.state_dir != st
                    or operator_service.task_service.workspace != ws
                    or operator_service.task_service.state_dir != st):
                raise ValueError("operator service runtime differs from GUI runtime")
        elif operator_service is not None or operator_token_file is not None or operator_profiles is not None:
            raise ValueError("operator configuration requires explicit enable_operator")
        else:
            self._owns_operator_service = False
        self.workspace = ws
        self.state_dir = st
        self.token_file = tf

        reader = MeshGuiObserverReader(
            state_dir=st,
            workspace=ws,
            extra_secrets=tuple(x for x in (observer_token, operator_token) if x),
        )
        auth_store = VolatileObserverAuthStore(
            expected_token=observer_token,
            ttl_s=session_ttl_s,
        )
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        self._httpd = _GuiHttpServer(
            (bind_ip, port),
            _GuiRequestHandler,
            address_family=family,
            reader=reader,
            auth_store=auth_store,
            is_https=False,
            audit_hook=audit_hook,
            operator_service=operator_service,
            operator_auth_store=VolatileObserverAuthStore(expected_token=operator_token, ttl_s=session_ttl_s)
                                if operator_token else None,
            state_dir=st,
        )
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._httpd.bound_port

    @property
    def base_url(self) -> str:
        return self._httpd.base_url

    def start_in_background(self) -> str:
        if self._thread is not None and self._thread.is_alive():
            return self.base_url
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="agent-mesh-gui-http",
            daemon=True,
        )
        self._thread.start()
        return self.base_url

    def serve_forever(self) -> None:
        self._httpd.serve_forever(poll_interval=0.25)

    def close(self) -> None:
        if self._owns_operator_service and self._httpd.operator_service is not None:
            self._httpd.operator_service.close()
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        self._httpd.server_close()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)


def serve_mesh_gui(
    *,
    workspace: Path,
    state_dir: Path,
    token_file: Path | None,
    host: str = "127.0.0.1",
    port: int = 0,
    session_ttl_s: float = DEFAULT_SESSION_TTL_S,
    enable_operator: bool = False,
    operator_token_file: Path | None = None,
    operator_profiles: dict | None = None,
    operator_service: Any = None,
) -> int:
    """CLI entrypoint helper for `agent-mesh gui`."""
    if token_file is None:
        raise ValueError(
            "Флаг --token-file обязателен (например: --token-file <state_dir>/credentials/observer.token)"
        )
    handle = MeshGuiServerHandle(
        workspace=workspace,
        state_dir=state_dir,
        token_file=token_file,
        host=host,
        port=port,
        session_ttl_s=session_ttl_s,
        enable_operator=enable_operator,
        operator_token_file=operator_token_file,
        operator_profiles=operator_profiles,
        operator_service=operator_service,
    )
    print(
        f"Router Agent Mesh Inspector listening on {handle.base_url} "
        f"(state_dir={handle.state_dir}, workspace={handle.workspace})",
        flush=True,
    )
    try:
        handle.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        handle.close()
    return 0
