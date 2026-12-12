# Router Agent Mesh Configuration

Router Agent Mesh uses explicit runtime configuration to establish filesystem boundaries, process roles, and security policies.

## RuntimeConfig Model

Every runtime resolves one workspace/state pair. Explicit paths are recommended;
CLI and protocols share the same resolver:

```python
from agent_mesh.runtime_config import RuntimeConfig
from pathlib import Path

config = RuntimeConfig(
    workspace=Path("C:/Work/Projects/app"),
    state_dir=Path("C:/Users/User/AppData/Local/agent_mesh"),
    gateway_url="http://127.0.0.1:4940",
    role="operator",
)
```

### Filesystem Boundary Invariants

1. **Workspace Directory**:
   - Must be an existing directory on disk (`workspace.is_dir()`).
   - All relative commands, worktrees, and file payloads must resolve inside this path.
2. **State Directory**:
   - Must reside **outside** the workspace (`state_dir != workspace and not state_dir.is_relative_to(workspace)`).
   - Stores credential tokens, SQLite task databases, and attempt run records.
   - Separating state avoids putting credentials and mutable logs in the task workspace. This is not an OS sandbox: an unrestricted process with the same account may still read other directories.
3. **Workspace Binding**:
   - `init` records `workspace_binding.json` under a lock. A conflicting workspace is rejected, including when `--force` is requested.
   - An existing unbound task database is not silently adopted; migrate it explicitly instead of overwriting its provenance.

## Security Roles & Token Files

The mesh provisions three distinct roles in `state_dir/gateway_tokens.json` and `state_dir/credentials/`:

| Role | Default Scopes | Capabilities |
|---|---|---|
| `operator` | `task:send`, `task:get`, `task:list`, `task:cancel`, `worktree:create`, `board:read`, `board:write`, `board:claim`, `health:read` | Root control plane; dispatches tasks, manages worktrees, cancels operations. Can open single delegation hop. |
| `worker` | `task:get`, `board:read`, `board:write`, `board:claim` | Leaf worker; executes assigned tasks and participates on the coordination board. Blocked from delegating further tasks. |
| `observer` | `task:get`, `task:list`, `board:read`, `health:read` | Read-only inspection, telemetry, and diagnostics. |

### Redaction Policy (MK7)

Token values are private secrets. Under no circumstances may token values be printed to stdout, logged to files, or returned in diagnostic health snapshots (`/health`). Diagnostics report only whether the token registry and role token files are `Present` or `Missing`.

## Environment Variables

| Variable | Description | Default |
|---|---|---|
| `MESH_WORKSPACE` | Path to execution workspace | Binding workspace when state selected, otherwise current directory |
| `MESH_STATE_DIR` | Path to runtime state directory | `%LOCALAPPDATA%/router_agent_mesh/workspaces/<workspace-hash>` on Windows; `$XDG_STATE_HOME/router_agent_mesh/workspaces/<workspace-hash>` or `~/.local/state/...` elsewhere |
| `ROUTER_V6_STATE_DIR` | Compatibility state override, below explicit argument and `MESH_STATE_DIR` | Unset |
| `MESH_GATEWAY_URL` | Gateway URL endpoint | `http://127.0.0.1:4940` |
| `MESH_ROLE` | Role to assume (`operator`, `worker`, `observer`) | `operator` |
| `MESH_TOKEN_FILE` | Override path to private role token file | `state_dir/credentials/{role}.token` |
| `ROUTER_BUS_HOP` | Signed delegation hop token passed to children | None |

Explicit `--workspace`/`--state-dir` precede environment values. A selected state
binding is used only if workspace was not explicitly supplied. An uninitialized
Inspector convenience command fails rather than silently displaying another
empty runtime. The GUI-02 flags `--enable-operator`, `--operator-token-file` and
`--operator-profiles-file` are explicit local configuration; observer mode is the
default. See [GUI configuration](gui.md).
