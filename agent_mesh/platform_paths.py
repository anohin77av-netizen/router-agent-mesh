"""Cross-platform per-user state and configuration path helpers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import os
from pathlib import Path


def user_state_base(
    environ: Mapping[str, str] | None = None,
    *,
    os_name: str | None = None,
) -> Path:
    """Return the per-user local state root without creating it."""
    env = os.environ if environ is None else environ
    plat = os.name if os_name is None else os_name
    if plat == "nt":
        raw = env.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    else:
        raw = env.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(raw).expanduser()


def ensure_private_dir(path: Path, *, os_name: str | None = None) -> Path:
    """Create directory (if needed) and restrict permissions to owner on POSIX."""
    plat = os.name if os_name is None else os_name
    path.mkdir(parents=True, exist_ok=True)
    if plat != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def app_state_dir(
    app_name: str = "router_agent_mesh",
    *,
    env_vars: Sequence[str] = ("MESH_STATE_DIR", "ROUTER_V6_STATE_DIR"),
    environ: Mapping[str, str] | None = None,
    os_name: str | None = None,
    create: bool = True,
) -> Path:
    """Resolve and optionally create an application state directory."""
    env = os.environ if environ is None else environ
    override = ""
    for var in env_vars:
        val = env.get(var)
        if val:
            override = val
            break
    if override:
        base = Path(override).expanduser().resolve()
    else:
        base = user_state_base(env, os_name=os_name) / app_name
    if create:
        ensure_private_dir(base, os_name=os_name)
    return base
