# Recovery, Quarantine, and Evidence

In distributed and multi-process agent systems, failure to cleanly terminate or observe a process is a critical reliability hazard. Router Agent Mesh handles uncertain lifecycles through explicit evidence records and quarantine states.

## The Evidence Principle

A process termination is never inferred from:
- A failed observation or query timeout.
- A missing PID.
- A zero creation timestamp.
- A client-side cancellation request alone.

Instead, the mesh requires **positive evidence** from the operating system before marking a task as stopped.

## Task States and Evidence Flow

```
+------------+       claim        +------------+
|   QUEUED   +------------------->+  RUNNING   |
+-----+------+                    +-----+------+
      |                                 |
      | cancel (pre-launch)             |
      v                                 |
+------------+                          |
|  CANCELED  |                          |
| (verified) |                          |
+------------+                          |
                                        v
                          +-------------+-------------+
                          |   Process Exit Observed?  |
                          +------+-------------+------+
                                 |             |
                        Positive |             | Unconfirmed /
                        Evidence |             | Query Failure
                                 v             v
                          +------------+ +------------+
                          | COMPLETED/ | | QUARANTINE |
                          |  FAILED    | |  (UNKNOWN) |
                          +------------+ +-----+------+
                                               |
                                               v
                                         agent-mesh reconcile
```

## Quarantine Management

When an attempt's guardian process or Job cannot provide positive termination evidence before the collection deadline expires:
1. The task is marked as `quarantined` with `cleanup_state = unknown`.
2. The attempt directory is preserved under `state_dir/attempts/{task_key}/{nonce}/`.
3. The mesh **refuses to automatically replay or relaunch** that task to prevent duplicate concurrent processes.
4. An operator inspects and resolves the attempt using:
   ```powershell
   agent-mesh reconcile TASK_ID
   ```
5. Reconciliation inspects the Job handle and process identity. If verified dead, the record is transitioned to settled. If still alive, it writes cancellation signals and terminates the verified tree.

## Startup Order & Dual-Process Supervision (`8766` -> `4940`)

Router Agent Mesh runs as a two-process local stack: the **Shared MCP daemon** (`127.0.0.1:8766`) and the **Agent Mesh Gateway** (`127.0.0.1:4940`).

### Entry Points & Commands

| Command | Purpose | Notes |
|---|---|---|
| `python scripts/shared_mcp_control.py stack-run` | Primary foreground stack supervisor | Supervises both `8766` and `4940` in independent child loops with readiness gating and backoff restart. |
| `python scripts/shared_mcp_control.py install-stack-task` | Register Windows `ONLOGON` scheduled task | Configures hidden PowerShell + `python.exe` running `stack-run` at logon with unlimited execution time and battery-safe settings. |
| `scripts/start_agent_mesh.cmd` | Manual / emergency Gateway launcher | Runs `python -B -m agent_mesh doctor --offline` pre-check (initializing credentials if missing) before starting `python -B -m agent_mesh serve --host 127.0.0.1 --port 4940`. |

### Readiness Gate (`8766` -> `4940`)

```mermaid
flowchart LR
    S["stack-run (Foreground Job)"] --> L1["Child Loop 1: Shared MCP (127.0.0.1:8766)"]
    L1 -->|"GET /healthz: WARMING -> READY"| G{"Readiness Gate"}
    G -->|"READY"| L2["Child Loop 2: Agent Mesh Gateway (127.0.0.1:4940)"]
    L1 -.->|"Exit without daemon.stop"| B1["Exponential Backoff Restart (8766 only)"]
    L2 -.->|"Exit without daemon.stop"| B2["Exponential Backoff Restart (4940 only)"]
```

1. **Shared MCP starts first**: `127.0.0.1:8766` (`shared_mcp_server.py`) acquires `daemon.lock` and performs heavy router/GPU module initialization before serving traffic.
2. **Wait for `WARMING` -> `READY`**: The supervisor polls `http://127.0.0.1:8766/healthz` until Shared MCP transitions from `WARMING` to `READY`.
3. **Gateway starts second**: Only after `8766` is `READY` does the supervisor launch `Agent Mesh Gateway` (`127.0.0.1:4940`, `/health`). This prevents `ECONNREFUSED` races for IDE/MCP clients and downstream gateway adapters at Windows logon.

### Independent Child Loops, Task Scheduler & `daemon.stop`

- **Two independent supervised child loops**: `8766` and `4940` run under separate supervision loops inside `stack-run`. Restarting or recovering `8766` does **not** terminate `4940`; the Gateway stays online and isolates backend outages via its circuit breaker.
- **Windows Task Scheduler Job Object & `Event ID 102`**: Windows Task Scheduler places task processes inside a Job Object and denies `CREATE_BREAKAWAY_FROM_JOB`. If a scheduled task invokes a fire-and-forget `start` wrapper that exits `0`, Task Scheduler logs **`Event ID 102`** (task completed), closes the Job Object under any orphaned child processes (silently killing them), and does **not** trigger `RestartCount` recovery. Running `stack-run` in the foreground keeps the Task Scheduler Job alive while handling child restarts internally.
- **`daemon.stop` sentinel vs. crash recovery**: An explicit `stop` command writes the `daemon.stop` sentinel inside the daemon state directory (`%LOCALAPPDATA%\router_v6` on Windows; `~/.router_v6` elsewhere). When a child exits:
  - **`daemon.stop` present**: Treated as an intentional operator stop; the supervised process exits cleanly without auto-restart.
  - **`daemon.stop` absent** (crash or external kill such as `taskkill`): The affected child loop automatically restarts with **exponential backoff**.

## Health States, Circuit Breaker & Crash Forensics

### Gateway `/health` Contract (`127.0.0.1:4940/health`)

| State | Meaning |
|---|---|
| `READY` | Gateway and required backends (including `shared_mcp`) are healthy and ready for dispatch (HTTP `200`). |
| `WARMING` | Gateway or required dependency is still initializing; readiness gate has not yet cleared. |
| `DEGRADED` | Gateway is reachable, but a backend dependency is unhealthy or its circuit breaker is open. |
| `DOWN` | Gateway supervisor is down or unable to serve traffic (returns HTTP `503`). |

Backend telemetry is reported under `backends.shared_mcp` with:
- `state`: Current backend health/breaker state.
- `latency_ms`: Last probe round-trip latency in milliseconds.
- `last_ok_at`: Timestamp of the last successful `8766` probe.

### Circuit Breaker & `BACKEND_UNAVAILABLE` Fast-Fail

- When `Shared MCP` (`127.0.0.1:8766`) fails health/transport checks and trips the circuit breaker, subsequent backend calls **fail fast in `< 100 ms`** with `BACKEND_UNAVAILABLE` instead of blocking on socket timeouts.
- Error payloads include actionable recovery hints (e.g., check `http://127.0.0.1:8766/healthz`, inspect `daemon.log` and `daemon_faulthandler.log`, verify `python scripts/shared_mcp_control.py status`, or run `python -m agent_mesh doctor`).

### Crash Forensics & Diagnostics

- **`daemon_faulthandler.log`** (`%LOCALAPPDATA%\router_v6\daemon_faulthandler.log`): Captures Python `faulthandler` fatal tracebacks (access violations, C-extension/COM/GPU aborts, fatal signals) when a daemon dies without raising a Python exception.
- **`daemon.log`** (`%LOCALAPPDATA%\router_v6\daemon.log`): Captures stdout/stderr and supervisor exit records including exact `returncode=...` values to distinguish clean exits (`0`), Win32 console/abort codes, and external terminations.
- **`python -m agent_mesh doctor`**:
  - Standard mode checks Python `>= 3.11`, Windows Job Object API (`kernel32`), CLI dependencies, MK7-redacted credential presence, and live local service probes—including an **authenticated `8767` probe**.
  - `--offline` mode (`python -m agent_mesh doctor --offline`) validates local runtime prerequisites and paths without live socket probes; used as the pre-check inside `scripts/start_agent_mesh.cmd`.

## Queued Task TTL (`expired`) & Operational Forensics

### Stale `queued` Task Expiration (`ROUTER_QUEUED_TASK_TTL_S`)

- Tasks that remain in `queued` (pre-launch) longer than `ROUTER_QUEUED_TASK_TTL_S` automatically transition to **`expired`** and record a **`task_expired`** event in the SQLite event journal (`tasks.sqlite3`).
- Legacy `queued` records created before `created_at` was persisted are also evaluated during TTL expiration so stale pre-upgrade queue entries do not remain stuck indefinitely.
- **Evidence boundary**: Only pre-launch `queued` tasks (`execution_started = false`) can transition to `expired`. Once `execution_started = true`, termination still requires positive process/Job exit evidence or explicit `agent-mesh reconcile TASK_ID`.
- To inspect only active/non-terminal tasks (excluding `completed`, `failed`, `canceled`, and `expired`), run:
  ```powershell
  python -m agent_mesh status --active
  ```

### Incident Forensics (2026-11-27)

- **`mesh-desktop_mcp-*` (4 failed tasks)**: Caused by deterministic execution budget expiration (`error_cause=budget`, `cli_exit=124`) enforced by the attempt guardian's monotonic deadline—verified tree termination, not a daemon crash or containment leak.
- **20:41 silent termination of an ad-hoc `start` process**: Caused by Windows Job Object closure when the launching shell exited (`CREATE_BREAKAWAY_FROM_JOB` is denied inside parent Job Objects). Resolved by running the stack under the foreground `run` / `stack-run` supervisor loop alongside `faulthandler` (`daemon_faulthandler.log`) and `daemon.log` returncode logging.
