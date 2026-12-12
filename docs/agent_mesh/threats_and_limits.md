# Threats, Limits, and Operational Boundaries

Router Agent Mesh is designed for local developer workstations and controlled CI environments. Understanding its operational and security limits is essential for safe operation.

## Threat Model & Boundaries

### 1. Same-User Execution Is Not an OS Sandbox
- The mesh manages process lifecycles and enforces working directory constraints on spawned processes.
- **However, child processes run under the operating system account of the mesh process.**
- A malicious command executed as the local user could attempt to read or modify user files outside the workspace if OS permissions allow.
- If true security isolation from untrusted code is required, run the mesh inside an isolated OS user account, a virtual machine, or an OS container.

### 2. Network Exposure
- The gateway binds to `127.0.0.1` by default.
- Never expose the gateway port directly to an untrusted local network or the public Internet without an authenticating reverse proxy terminating TLS and enforcing IP allowlists.

### 3. Containment Scope (Windows Job Objects)
- Windows Job Object containment guarantees that processes enrolled in the Job (and their direct child/grandchild processes created via standard process APIs) are terminated atomically when the Job handle is closed.
- **Limits:**
  - Processes spawned through out-of-process COM servers, Windows Services, or RPC daemons run in separate process contexts and are not contained by the child's Job Object.
  - The direct provider requires Windows 10/11 for Job containment. On non-Windows platforms, contained execution is reported as unsupported rather than faking containment.

### 4. Process Observation & PID Recycling
- Operating system Process IDs (PIDs) are recycled rapidly under high load. A PID alone is never sufficient authority to identify or terminate a process.
- The mesh pairs PIDs with high-resolution creation timestamps (`ProcessIdentity(pid, creation_time)`).
- If a query fails or returns zero, the mesh marks the observation as `UNKNOWN` rather than guessing that the process has exited.

### 5. Execution Budgets & Timeouts
- All executions must specify a finite execution deadline (maximum 620 seconds).
- Queue waiting, Qwen RPC dispatch, command execution, and cleanup observation use separate monotonic clocks.
- A task cancellation request is an intent signal; the task outcome is marked `canceled` only after positive verification of process termination.
