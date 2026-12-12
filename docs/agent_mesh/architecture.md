# Router Agent Mesh Architecture

Router Agent Mesh is a standalone, local orchestration service for command-line agents and developer tools. It provides authenticated JSON-RPC ingress, MCP and ACP protocol adapters, a coordination message board, and durable process execution and cleanup evidence.

## System Components

```
+-------------------------------------------------------------+
|                      Client Ingress                         |
|  +--------------------+  +----------------+  +-----------+  |
|  | A2A Gateway (HTTP) |  | MCP Stdio Bus  |  | ACP Bridge|  |
|  |   port 4940 (JSON) |  | (Claude/Cursor)|  | (VS Code) |  |
+--+---------+----------+--+-------+--------+--+-----+-----+--+
             |                     |                 |
             +---------------------+-----------------+
                                   |
                     +-------------v-------------+
                     |       RuntimeConfig       |
                     | - Explicit workspace      |
                     | - Explicit state directory|
                     | - Scoped Token Registry   |
                     |   (operator/worker/obs)   |
                     +-------------+-------------+
                                   |
                     +-------------v-------------+
                     |         TaskBook          |
                     | - SQLite transactional log|
                     | - Immutable ownership     |
                     | - Single-claim execution  |
                     | - Quarantined attempts    |
                     +-------------+-------------+
                                   |
                     +-------------v-------------+
                     |     ExecutionManager      |
                     | Provider: direct | qwen   |
                     | - Durable attempt dir     |
                     | - Windows Job containment |
                     | - Monotonic deadlines     |
                     | - Positive stop evidence  |
                     +---------------------------+
```

## Core Subsystems

### 1. Ingress & Adapters
- **A2A Gateway (`agent_mesh.a2a_mk4_gateway`)**: JSON-RPC 2.0 server over HTTP (default `http://127.0.0.1:4940`). Exposes `GET /.well-known/agent-card.json`, `GET /health`, and JSON-RPC methods (`message/send`, `tasks/send`, `tasks/get`, `tasks/cancel`).
- **MCP Adapter (`agent_mesh.router_bus_mcp`)**: Model Context Protocol stdio server exposing agent execution, task inspection, and message board tools to Claude Desktop, Cursor, and MCP clients.
- **ACP Adapter (`agent_mesh.acp_a2a_bridge`)**: Agent Control Protocol bridge translating stdio JSON-RPC sessions from VS Code Acpira to A2A Gateway requests.

### 2. Authentication & Delegation Context
- **ScopedTokenRegistry (`agent_mesh.bus_config`)**: Manages per-role Bearer tokens (`operator`, `worker`, `observer`). Constant-time HMAC comparison prevents timing attacks. Token values are never emitted in logs, health snapshots, or error messages (MK7 redaction rule).
- **Signed Hop Hierarchy (`agent_mesh.bus_lifecycle`)**: Leaf contexts inherit signed hop context via `ROUTER_BUS_HOP`. Leaves are restricted from executing nested agent delegations.

### 3. Execution & Process Containment
- **ExecutionManager (`agent_mesh.execution`)**: Orchestrates attempts under an explicit provider (`direct` or `qwen`). Does not perform silent retries across providers upon failure.
- **Windows Job Object Containment**: On Windows 10/11, tasks are atomically enrolled in a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Child and grandchild processes cannot escape termination.
- **Process Observation (`agent_mesh.process_control`)**: Distinguishes `OWNED_LIVE`, `VERIFIED_EXITED`, `IDENTITY_MISMATCH`, and `UNKNOWN`. PIDs alone are never treated as kill authority; creation timestamps and handles verify process identity.

### 4. Task State & Quarantine
- **TaskBook (`agent_mesh.task_store`)**: SQLite-backed ACID store for tasks. Enforces:
  - Unique, immutable owner identity per task ID.
  - Atomic single-claim execution.
  - Separation of cancellation intent from verified termination evidence.
  - Quarantined attempts when cleanup evidence cannot be positively confirmed.
