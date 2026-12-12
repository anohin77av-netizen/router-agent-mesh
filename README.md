# Router Agent Mesh

Local CLI orchestration for Windows, with authenticated MCP/A2A/ACP interfaces,
durable task records, process-lifecycle evidence and a browser inspector.
Apache-2.0. Python 3.11 or newer. Core dependencies are Pydantic, jsonschema and websockets.
AI CLIs are optional external providers with their own accounts and permissions.
CAD, KOMPAS and GPU installations are not required.

## Install

From a downloaded release directory:

```powershell
python -m pip install .\router_agent_mesh-0.1.0-py3-none-any.whl
agent-mesh doctor --offline
```

From this source distribution, for development:

```powershell
python -m pip install ".[dev]"
python -m pytest -c pyproject.toml tests/product
```

Turn status queries use websockets against an existing local Codex App Server.
Pass both the original thread ID and turn ID to `agent-mesh codex-turn-status`.

The Router source installation supports structured test verification through the
existing shared MCP daemon. Supply `ROUTER_V6_SHARED_MCP_TOKEN` to the gateway
process to enable this route. The gateway reports test results with an
`INCOMPLETE` disposition while trusted candidate attestation is unavailable.

## First workspace and inspector

Use an existing workspace directory and a separate private runtime directory.
Run each command separately. Do not append the browser URL to a terminal command.

```powershell
$meshWorkspace = 'C:\work\my-project'
$meshState = "$env:LOCALAPPDATA\router-agent-mesh\my-project"
agent-mesh init --workspace "$meshWorkspace" --state-dir "$meshState"
agent-mesh gui --workspace "$meshWorkspace" --state-dir "$meshState" --token-file "$meshState\credentials\observer.token" --port 8787
```

Open http://127.0.0.1:8787/ in a browser. In a second local terminal, copy the
observer token into the clipboard, then paste it into the login form:

```powershell
Get-Content "$env:LOCALAPPDATA\router-agent-mesh\my-project\credentials\observer.token" | Set-Clipboard
```

An empty new runtime contains no historical tasks. All producers and the inspector
must use the same selected state directory. Credentials must not be pasted into
issues, screenshots, chat, source control or URLs. Existing credentials are not
overwritten unless explicitly requested.

Create and inspect a registered task in that same runtime:

```powershell
agent-mesh run --workspace "$meshWorkspace" --state-dir "$meshState" --task-id first-smoke --deadline 30 -- python -c "print('mesh-ready')"
agent-mesh status --workspace "$meshWorkspace" --state-dir "$meshState" first-smoke
```

Use a fresh task ID for the next run. A task's execution result and cleanup proof
are separate facts. For the separately authenticated, opt-in operator panel and
fixed startup profiles, see [GUI-02](docs/agent_mesh/gui.md#5-явное-включение-gui-02).

## Capabilities and limits

- Read-only GUI is the default observer surface. Operator functionality must be
  explicitly enabled and authenticated separately; an observer is never an operator.
- A single headless CLI invocation is not a persistent native ACP conversation.
  Consult the provider capability matrix before requiring session continuation or
  permission callbacks. Installed and authenticated are different states.
- Process execution budget, shell RPC deadline and delivery slack are distinct.
  There is no universal 620-second product ceiling.
- Cancellation is confirmed only by process-tree evidence; an acknowledgement or
  a missing PID is not proof that the whole tree stopped.
- Windows process containment is the supported execution platform. Cross-platform
  containment and remote multi-node operation are not implied by portable Python code.
- Account-wide CLI permission settings may automatically approve operations. A
  permission test must observe a real callback, external decision and resumed turn.

## Documentation and verification

See [core and commercial services](docs/agent_mesh/commercial.md), [quickstart](docs/agent_mesh/quickstart.md), [GUI](docs/agent_mesh/gui.md), [providers](docs/agent_mesh/providers.md),
[configuration](docs/agent_mesh/configuration.md), [recovery](docs/agent_mesh/recovery.md),
[protocol](docs/agent_mesh/protocol.md) and [threats and limits](docs/agent_mesh/threats_and_limits.md).
In the source archive these documents live in `docs/agent_mesh/`.

Build a clean allowlisted release with:

```powershell
python scripts/build_mesh_release.py --output-dir dist/release
```

The release contains wheel, sdist, source archive and checksums. Generated runtime
state, credentials, CAD/GPU data, browser binaries and node_modules are excluded.
Live provider tests require an authenticated local CLI; deterministic tests do not
establish live provider readiness. Publication and remote CI execution are separate
actions and are not asserted by a successful local build.
