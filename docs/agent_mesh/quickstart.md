# Quickstart Guide

This guide walks through initializing and running Router Agent Mesh on Windows 10/11.

## 1. Installation

Create a fresh virtual environment with Python >= 3.11:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
```

## 2. Initialize Runtime Environment

Establish an explicit workspace directory and an external state directory:

```powershell
$meshWorkspace = (New-Item -ItemType Directory -Force .\scratch).FullName
$meshState = Join-Path $env:LOCALAPPDATA 'router_agent_mesh\quickstart'

agent-mesh --workspace $meshWorkspace --state-dir $meshState init
```

This creates:
- `gateway_tokens.json` (role bearer tokens)
- `credentials/operator.token`
- `credentials/worker.token`
- `credentials/observer.token`
- `workspace_binding.json` and an initialized `tasks.sqlite3` for this workspace

All CLI/protocol producers and Inspector must select the same workspace/state.
Explicit arguments take precedence over environment variables. Without an explicit
state, the default directory is keyed by workspace; an existing binding can also
select its workspace when only state is supplied. Conflicting bindings fail without
resetting credentials. `init --force` does not rebind another workspace.

## 3. Verify System Health

Run the diagnostic doctor to inspect runtime requirements:

```powershell
agent-mesh --workspace $meshWorkspace --state-dir $meshState doctor
```

## 4. Run the Gateway Service

Start the local gateway listener:

```powershell
agent-mesh --workspace $meshWorkspace --state-dir $meshState serve --provider direct
```

The gateway listens at `http://127.0.0.1:4940`.

## 5. Direct Execution

You can also execute commands directly through the CLI harness:

```powershell
agent-mesh --workspace $meshWorkspace --state-dir $meshState run --task-id quickstart-smoke --deadline 30 -- python -c "print('mesh-ready')"
agent-mesh --workspace $meshWorkspace --state-dir $meshState status quickstart-smoke
```

`run` and `exec` register canonical tasks; use a new task ID for another execution.
The raw command output is separate from metadata. `--json` prints the task/runtime
receipt instead of raw output. Acknowledged cancellation is not proof of tree exit.

## 6. Inspect the same task

In a second terminal select the same values and start the observer:

```powershell
agent-mesh inspector --workspace "$meshWorkspace" --state-dir "$meshState" --port 8787
```

The `inspector` convenience command requires the initialized runtime and selects
its observer credential file. `gui` requires explicit `--token-file`. Open
http://127.0.0.1:8787/ and copy only the local observer token into the login form.
The `quickstart-smoke` task and cleanup evidence appear in the Inspector.
For separately authenticated operator startup, fixed profiles and confirmations,
see [GUI-02](gui.md#5-явное-включение-gui-02).
