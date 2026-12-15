from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import secrets
import tempfile
from dataclasses import dataclass, field
from typing import Iterable, Any, Dict, FrozenSet, Optional, Sequence, Set

from .platform_paths import app_state_dir


def state_dir() -> pathlib.Path:
    """Return per-user state directory for Router v6 Bus with restricted permissions."""
    return app_state_dir("router_agent_mesh")


def write_private_file(path: pathlib.Path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def workspace_hash(workspace: pathlib.Path) -> str:
    norm = str(workspace.resolve()).lower() if os.name == "nt" else str(workspace.resolve())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def gateway_token_path() -> pathlib.Path:
    override = os.environ.get("ROUTER_V6_GATEWAY_TOKEN_FILE")
    if override:
        return pathlib.Path(override).expanduser().resolve()
    return state_dir() / "gateway_tokens.json"


@dataclass(frozen=True)
class PrincipalIdentity:
    role: str
    token: str
    scopes: FrozenSet[str] = field(default_factory=frozenset)
    max_depth: int = 1
    owner_id: str = ""

    def has_scope(self, scope: str) -> bool:
        return _has_scope(self.scopes, scope)


def _has_scope(scopes: Iterable[str] | None, required: str) -> bool:
    return any(s in ("*", required) for s in scopes or ())


def _token_owner_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


def _validate_owner_id(owner_id: str) -> str:
    if not isinstance(owner_id, str) or not owner_id or len(owner_id) > 128:
        raise ValueError("owner_id must be a non-empty string up to 128 chars")
    if any(ord(c) < 32 or ord(c) == 127 for c in owner_id):
        raise ValueError("owner_id contains invalid control characters")
    return owner_id


class ScopedTokenRegistry:
    """Manages per-role Bearer tokens (operator, worker, observer) with constant-time lookup."""

    DEFAULT_SCOPES: Dict[str, Set[str]] = {
        "operator": {
            "task:send",
            "task:get",
            "task:list",
            "task:cancel",
            "worktree:create",
            "board:read",
            "board:write",
            "board:claim",
            "inbox:send",
            "inbox:lease",
            "inbox:ack",
            "health:read",
        },
        "worker": {
            "task:get",
            "board:read",
            "board:write",
            "board:claim",
            "inbox:send",
            "inbox:lease",
            "inbox:ack",
        },
        "reviewer": {"task:get", "board:read", "forum:review", "health:read"},
        "observer": {
            "task:get",
            "task:list",
            "board:read",
            "health:read",
        },
        "chatgpt_web": {
            "consult:read",
            "consult:submit",
        },
    }

    def __init__(
        self,
        tokens_by_role: Dict[str, str],
        scopes_by_role: Optional[Dict[str, Set[str]]] = None,
        owners_by_token_key: Optional[Dict[str, str]] = None,
    ) -> None:
        if not isinstance(tokens_by_role, dict) or not tokens_by_role:
            raise ValueError("at least one role credential is required")
        valid_roles = set(self.DEFAULT_SCOPES)
        if any(role not in valid_roles for role in tokens_by_role):
            raise ValueError("unknown credential role")
        if any(not isinstance(token, str) or not token or len(token) > 4096
               or any(ord(c) <= 32 or ord(c) == 127 for c in token)
               for token in tokens_by_role.values()):
            raise ValueError("role credentials must be nonempty bearer tokens")
        if len(set(tokens_by_role.values())) != len(tokens_by_role):
            raise ValueError("each credential role must have a distinct token")
        self.tokens_by_role = dict(tokens_by_role)
        selected = self.DEFAULT_SCOPES if scopes_by_role is None else scopes_by_role
        if not isinstance(selected, dict) or any(role not in valid_roles for role in selected):
            raise ValueError("invalid scope roles")
        self.scopes_by_role = {}
        for role, scopes in selected.items():
            if not isinstance(scopes, (set, frozenset, list, tuple)) or any(not isinstance(scope, str) for scope in scopes):
                raise ValueError("scopes must contain strings")
            self.scopes_by_role[role] = set(scopes)
        self._owners_by_token_key: Dict[str, str] = {}
        if owners_by_token_key:
            for tkey, owner in owners_by_token_key.items():
                self._owners_by_token_key[str(tkey)] = _validate_owner_id(str(owner))

    @classmethod
    def generate_fresh(cls, token_file: Optional[pathlib.Path] = None) -> "ScopedTokenRegistry":
        tokens = {
            "operator": secrets.token_urlsafe(32),
            "worker": secrets.token_urlsafe(32),
            "observer": secrets.token_urlsafe(32),
        }
        reg = cls(tokens_by_role=tokens)
        target = token_file or gateway_token_path()
        payload = {
            "version": "1.2.0",
            "tokens": tokens,
            "scopes": {k: sorted(v) for k, v in reg.scopes_by_role.items()},
        }
        write_private_file(target, json.dumps(payload, indent=2))
        return reg

    @classmethod
    def load_from_disk(cls, token_file: Optional[pathlib.Path] = None, *, create: bool = False) -> "ScopedTokenRegistry":
        target = token_file or gateway_token_path()
        if target.exists():
            raw = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not isinstance(raw.get("tokens"), dict):
                raise ValueError("invalid credential registry")
            tokens = raw["tokens"]
            scopes = raw.get("scopes")
            owners = raw.get("owners") if isinstance(raw.get("owners"), dict) else None
            if tokens:
                reg = cls(tokens_by_role=tokens, scopes_by_role=scopes, owners_by_token_key=owners)
                extra = raw.get("extra_tokens")
                if isinstance(extra, list):
                    for item in extra:
                        if isinstance(item, dict) and item.get("role") and item.get("token"):
                            reg.add_token(
                                str(item["role"]),
                                str(item["token"]),
                                owner_id=str(item["owner_id"]) if item.get("owner_id") else None,
                            )
                return reg
        legacy = target.parent / "gateway_token"
        if legacy.exists():
            tok = legacy.read_text(encoding="utf-8").strip()
            return cls(tokens_by_role={"operator": tok})
        if create:
            return cls.generate_fresh(target)
        raise FileNotFoundError("credential registry is not initialized; run agent-mesh init")

    def authenticate(self, bearer_token: str) -> Optional[PrincipalIdentity]:
        if not bearer_token:
            return None
        matched_role: Optional[str] = None
        matched_token: Optional[str] = None
        pairs = list(self.tokens_by_role.items()) + list(getattr(self, "_extra", []))
        for role, expected in pairs:
            if hmac.compare_digest(bearer_token.encode("utf-8"), expected.encode("utf-8")):
                matched_role = role
                matched_token = expected
        if matched_role is None or matched_token is None:
            return None
        scopes = frozenset(self.scopes_by_role.get(matched_role, set()))
        # Operator may open one delegation. Worker and observer may not.
        max_depth = 1 if matched_role == "operator" else 0
        tkey = _token_owner_key(matched_token)
        owner_id = self._owners_by_token_key.get(tkey, tkey)
        return PrincipalIdentity(
            role=matched_role,
            token=matched_token,
            scopes=scopes,
            max_depth=max_depth,
            owner_id=owner_id,
        )

    def non_worker_owner_ids(self) -> set[str]:
        pairs = list(self.tokens_by_role.items()) + list(getattr(self, "_extra", []))
        return {self._owners_by_token_key.get(key, key) for role, token in pairs
                if role != "worker" and token for key in [_token_owner_key(token)]}

    def forum_roles(self) -> dict[str, str]:
        """Resolve local assignment candidates without returning credentials."""
        roles = {}
        for role, token in list(self.tokens_by_role.items()) + list(getattr(self, "_extra", [])):
            scopes = self.scopes_by_role.get(role, set())
            if _has_scope(scopes, "board:read") and (_has_scope(scopes, "forum:review") or
                    all(_has_scope(scopes, s) for s in ("board:write", "inbox:send"))):
                key = _token_owner_key(token)
                roles[self._owners_by_token_key.get(key, key)] = role
        return roles

    def get_token_for_role(self, role: str) -> str:
        """Return bearer token for a role (operator/worker/observer/chatgpt_web)."""
        if role not in self.tokens_by_role:
            raise KeyError(f"unknown role: {role}")
        return self.tokens_by_role[role]

    def ensure_role_token(self, role: str, token_file: Optional[pathlib.Path] = None) -> str:
        """Ensure a dedicated bearer token exists for ``role`` and persist safely (MK7)."""
        if role not in self.DEFAULT_SCOPES:
            raise ValueError(f"unknown credential role: {role}")
        created = False
        if role not in self.tokens_by_role:
            self.tokens_by_role[role] = secrets.token_urlsafe(32)
            created = True
        if role not in self.scopes_by_role or not self.scopes_by_role[role]:
            self.scopes_by_role[role] = set(self.DEFAULT_SCOPES[role])
            created = True
        if token_file is not None and (created or not token_file.exists()):
            existing_raw: Dict[str, Any] = {}
            if token_file.exists():
                try:
                    loaded = json.loads(token_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        existing_raw = loaded
                except Exception:
                    existing_raw = {}
            payload: Dict[str, Any] = {
                "version": str(existing_raw.get("version") or "1.2.0"),
                "tokens": dict(self.tokens_by_role),
                "scopes": {k: sorted(v) for k, v in self.scopes_by_role.items()},
            }
            if isinstance(existing_raw.get("owners"), dict) and existing_raw["owners"]:
                payload["owners"] = existing_raw["owners"]
            if isinstance(existing_raw.get("extra_tokens"), list) and existing_raw["extra_tokens"]:
                payload["extra_tokens"] = existing_raw["extra_tokens"]
            write_private_file(token_file, json.dumps(payload, indent=2))
        return self.tokens_by_role[role]

    def add_token(self, role: str, token: str, *, owner_id: Optional[str] = None) -> None:
        """Register another principal of an existing role. The token is not logged."""
        ScopedTokenRegistry({role: token})
        if token in self.tokens_by_role.values() or any(value == token for _, value in getattr(self, "_extra", [])):
            raise ValueError("credential is already registered")
        tkey = _token_owner_key(token)
        if owner_id is not None:
            validated_owner = _validate_owner_id(owner_id)
            if validated_owner in self._owners_by_token_key.values():
                raise ValueError("owner_id is already bound to another credential")
            self._owners_by_token_key[tkey] = validated_owner
        extra = getattr(self, "_extra", None)
        if extra is None:
            extra = []
            self._extra = extra
        extra.append((role, token))


class ExecPolicy:
    """Defense-in-depth argv allow-list for gateway and verification gates."""

    SAFE_GIT_SUBCOMMANDS = {"status", "diff", "log", "rev-parse", "show", "branch", "worktree"}
    SAFE_PYTHON_MODULES = {"pytest", "ruff", "mypy", "unittest"}

    def __init__(self, allow_raw_argv: bool = False) -> None:
        self.allow_raw_argv = allow_raw_argv

    def validate(self, argv: Sequence[str]) -> None:
        if not argv or not isinstance(argv, (list, tuple)):
            raise ValueError("argv must be a non-empty list of strings")
        for item in argv:
            if not isinstance(item, str) or "\x00" in item:
                raise ValueError("Invalid argv element")
        if self.allow_raw_argv:
            return

        exe = pathlib.Path(argv[0]).name.lower()
        if exe.endswith(".exe"):
            exe = exe[:-4]

        if exe == "git":
            if len(argv) < 2 or argv[1] not in self.SAFE_GIT_SUBCOMMANDS:
                raise PermissionError(f"git subcommand not allowed by ExecPolicy: {argv[1:]}")
            for arg in argv[2:]:
                if arg.startswith("--upload-pack") or arg.startswith("--exec") or arg == "-c":
                    raise PermissionError(f"Unsafe git flag rejected by ExecPolicy: {arg}")
            return

        if exe in {"python", "python3", "py"}:
            if len(argv) >= 3 and argv[1] == "-m" and argv[2] in self.SAFE_PYTHON_MODULES:
                if argv[2] == "pytest":
                    for arg in argv[3:]:
                        if arg.startswith("-o") or arg.startswith("--override-ini"):
                            raise PermissionError("pytest -o/--override-ini is rejected by ExecPolicy")
                return
            raise PermissionError(
                f"Only `python -m {'|'.join(sorted(self.SAFE_PYTHON_MODULES))}` is permitted by ExecPolicy"
            )

        raise PermissionError(
            f"Executable '{argv[0]}' is not permitted by ExecPolicy (use --allow-raw-argv to override)"
        )


def load_agent_profiles(config_path: Optional[pathlib.Path] = None) -> Dict[str, Dict[str, Any]]:
    path = config_path
    if path is None:
        env_path = os.environ.get("ROUTER_V6_AGENTS_FILE")
        if env_path:
            path = pathlib.Path(env_path)
        else:
            default_candidates = [
                pathlib.Path("configs/agents.json"),
                pathlib.Path("configs/agents.example.json"),
            ]
            for cand in default_candidates:
                if cand.exists():
                    path = cand
                    break
    if path and path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get("agents", data)
    return {
        "qwen": {
            "argv": ["qwen", "--non-interactive", "--file", "{prompt_file}"],
            "supports_acp": False,
        }
    }
