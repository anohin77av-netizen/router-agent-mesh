"""Explicit runtime configuration shared by the gateway and stdio adapters.

Credentials are provisioned deliberately, never as a side effect of importing
or constructing a client. This is process policy, not isolation from code that
runs as the same operating-system user.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from pathlib import Path
import threading
import time
from typing import Mapping
from urllib.parse import urlsplit

from .bus_config import ScopedTokenRegistry, write_private_file
from .workspace_runtime import bind_runtime, check_binding, resolve_runtime_paths, RuntimePaths

ROLES = frozenset({"operator", "worker", "reviewer", "observer", "chatgpt_web"})
_INIT_LOCK = threading.Lock()


def is_leaf_context(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    if env.get("ROUTER_BUS_HOP"):
        return True
    if env.get("MESH_LEAF", "").lower() not in {"", "0", "false", "no"}:
        return True
    if env.get("MESH_ROLE", "").lower() in {"worker", "reviewer", "observer"}:
        return True
    try:
        return int(env.get("ROUTER_V6_DELEGATION_DEPTH", "0")) > 0
    except ValueError:
        return True


def validate_gateway_url(value: str) -> str:
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ValueError("invalid gateway URL")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("gateway URL must be HTTP(S) without embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("gateway URL cannot contain query or fragment")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("invalid gateway port") from exc
    return value.rstrip("/")


def validate_hop(value: str | None) -> str | None:
    if value is not None and (not isinstance(value, str) or not value or len(value) > 4096
                              or any(ord(c) <= 32 or ord(c) == 127 for c in value)):
        raise ValueError("invalid signed hop context")
    return value


@contextmanager
def _credential_init_lock(path: Path):
    """A bounded OS-backed lock; process death releases it automatically."""
    if not _INIT_LOCK.acquire(timeout=5):
        raise TimeoutError("credential initialization is busy")
    stream = None
    locked = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        stream = path.open("a+b")
        if stream.seek(0, 2) == 0:
            stream.write(b"\0")
            stream.flush()
        deadline = time.monotonic() + 5
        while not locked:
            try:
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("credential initialization is busy") from None
                time.sleep(0.05)
        yield
    finally:
        if stream is not None:
            if locked:
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
            stream.close()
        _INIT_LOCK.release()


@dataclass(frozen=True)
class RuntimeConfig:
    workspace: Path
    state_dir: Path
    gateway_url: str = "http://127.0.0.1:4940"
    role: str = "operator"
    token_file: Path | None = None
    hop_token: str | None = field(default=None, repr=False)
    leaf: bool = False

    def __post_init__(self):
        workspace = Path(self.workspace).expanduser().resolve()
        state = Path(self.state_dir).expanduser().resolve()
        if not workspace.is_dir():
            raise ValueError("workspace must be an existing directory")
        if self.role not in ROLES:
            raise ValueError("role must be operator, worker, reviewer, observer or chatgpt_web")
        if state == workspace or state.is_relative_to(workspace):
            raise ValueError("runtime state must be outside the execution workspace")
        check_binding(workspace, state)
        object.__setattr__(self, "workspace", workspace)
        object.__setattr__(self, "state_dir", state)
        object.__setattr__(self, "gateway_url", validate_gateway_url(self.gateway_url))
        object.__setattr__(self, "hop_token", validate_hop(self.hop_token))
        if self.token_file is not None:
            path = Path(self.token_file).expanduser().resolve()
            if path == workspace or path.is_relative_to(workspace):
                raise ValueError("credential file must be outside the execution workspace")
            object.__setattr__(self, "token_file", path)

    @classmethod
    def from_env(cls, *, workspace=None, state_dir=None, gateway_url=None, role=None,
                 token_file=None, environ: Mapping[str, str] | None = None):
        env = os.environ if environ is None else environ
        paths = resolve_runtime_paths(workspace=workspace, state_dir=state_dir, environ=env)
        effective_role = role if role is not None else env.get("MESH_ROLE", "operator")
        leaf = is_leaf_context(env)
        if leaf and effective_role == "operator":
            effective_role = "worker"
        return cls(workspace=paths.workspace, state_dir=paths.state_dir,
                   gateway_url=gateway_url if gateway_url is not None else env.get("MESH_GATEWAY_URL", "http://127.0.0.1:4940"),
                   role=effective_role,
                   token_file=token_file if token_file is not None else env.get("MESH_TOKEN_FILE"),
                   hop_token=env.get("ROUTER_BUS_HOP") or None, leaf=leaf)

    load = from_env

    @property
    def registry_path(self) -> Path:
        return self.state_dir / "gateway_tokens.json"

    def role_token_path(self, role: str | None = None) -> Path:
        selected = self.role if role is None else role
        if selected not in ROLES:
            raise ValueError("invalid credential role")
        return self.state_dir / "credentials" / f"{selected}.token"

    def read_token(self) -> str:
        if (self.leaf or is_leaf_context()) and self.role == "operator":
            raise PermissionError("leaf context cannot load operator credentials")
        path = self.token_file or self.role_token_path()
        with path.open("rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise ValueError("credential file is too large")
        try:
            token = raw.decode("utf-8").strip()
        except UnicodeError as exc:
            raise ValueError("invalid credential encoding") from exc
        if not token or token.startswith("{") or any(ord(c) <= 32 or ord(c) == 127 for c in token):
            raise ValueError("invalid role credential file")
        return token

    def initialize_credentials(self, overwrite: bool = False) -> ScopedTokenRegistry:
        if self.role != "operator" or self.leaf or is_leaf_context():
            raise PermissionError("only an explicit root operator may initialize credentials")
        bind_runtime(RuntimePaths(self.workspace, self.state_dir))
        with _credential_init_lock(self.state_dir / ".credentials.lock"):
            if self.registry_path.exists() and not overwrite:
                registry = ScopedTokenRegistry.load_from_disk(self.registry_path, create=False)
            else:
                registry = ScopedTokenRegistry.generate_fresh(self.registry_path)
            for role, token in registry.tokens_by_role.items():
                write_private_file(self.role_token_path(role), token)
            return registry


def add_runtime_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workspace")
    parser.add_argument("--state-dir")
    parser.add_argument("--gateway-url")
    parser.add_argument("--role", choices=sorted(ROLES))
    parser.add_argument("--token-file")


def config_from_namespace(args) -> RuntimeConfig:
    return RuntimeConfig.from_env(workspace=args.workspace, state_dir=args.state_dir,
                                  gateway_url=args.gateway_url, role=args.role, token_file=args.token_file)
