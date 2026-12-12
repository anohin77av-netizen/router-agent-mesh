# A2A Gateway Protocol Specification

The Router Agent Mesh Gateway implements the Agent-to-Agent (A2A) JSON-RPC 2.0 protocol over HTTP.

## Public Endpoints

### `GET /.well-known/agent-card.json`
Returns the public Agent Card describing service metadata, protocol version, capabilities, and registered skills.

### `GET /health`
Returns a redacted health snapshot of the supervisor and execution engine. Does not expose bearer tokens (MK7).

### `POST /a2a/v1` or `POST /`
Handles JSON-RPC 2.0 requests.

#### Headers
- `Authorization: Bearer <TOKEN>` (required)
- `X-Router-Bus-Hop: <SIGNED_HOP>` (optional, inherited in leaf contexts)
- `Content-Type: application/json`

#### Supported Methods

##### `message/send`
Dispatches a message or task to the bus.
```json
{
  "jsonrpc": "2.0",
  "id": "req-1",
  "method": "message/send",
  "params": {
    "message": {
      "role": "user",
      "parts": [
        {
          "kind": "data",
          "data": {
            "skill": "exec_argv",
            "argv": ["python", "--version"],
            "deadline_s": 30.0
          }
        }
      ]
    }
  }
}
```

##### `tasks/get`
Retrieves current status and artifacts for a registered task.
```json
{
  "jsonrpc": "2.0",
  "id": "req-2",
  "method": "tasks/get",
  "params": {
    "id": "task-uuid-1234"
  }
}
```

##### `tasks/cancel`
Requests cancellation of an ongoing task.
```json
{
  "jsonrpc": "2.0",
  "id": "req-3",
  "method": "tasks/cancel",
  "params": {
    "id": "task-uuid-1234"
  }
}
```

## Configured ACP Agent endpoint

Start the stdio endpoint with an explicitly configured provider profile.

```powershell
agent-mesh-acp --workspace C:\work\project --state-dir C:\mesh-state\project --agent-profile cursor
```

The endpoint negotiates ACP v1, creates sessions and forwards prompt blocks to
the configured managed provider. Profile IDs resolve through the workspace's
`configs/agent_mesh_agents.json` registry and the builtin profiles. Configure
Cursor's exact workspace trust and leaf timeout in that trusted profile when
required, following the provider guide. A prompt without a configured provider
is rejected before a task is created.

Each outer ACP prompt creates one managed provider invocation. The endpoint
streams actual provider updates, records the canonical task and closes the
provider with process-tree evidence. Cancellation signals that active invocation.
An uncertain close keeps its owner available for retry and records an uncertain
cleanup state. Provider child environments carry worker/leaf/depth-one context.

Permission requests from a native provider use the shared TaskService permission
records. A trusted local integration may bind the actual client to the GUI
operator service for browser approval. The native browser acceptance scenario
uses that integration. Separate stdio and GUI processes require a configured
permission controller for the same runtime. The stdio endpoint's outer sessions
do not establish native conversation reuse across separate provider invocations.

`--legacy-bridge` selects the older authenticated A2A forwarding route. Legacy
prompt requests require an explicit target agent or structured skill payload.
The bridge preserves text content blocks and rejects an omitted target before
dispatch.
