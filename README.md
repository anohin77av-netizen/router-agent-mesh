# Router Agent Mesh

[![Windows CI](https://github.com/anohin77av-netizen/router-agent-mesh/actions/workflows/agent-mesh.yml/badge.svg?branch=main)](https://github.com/anohin77av-netizen/router-agent-mesh/actions/workflows/agent-mesh.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/anohin77av-netizen/router-agent-mesh/blob/main/LICENSE)
![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB)
![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4)

### Bring your AI agents together. Make them work as a team.

**One local orchestration platform for multiple AI agents, CLI tools, desktop applications and development environments.**

Router Agent Mesh connects AI agents from different vendors into a coordinated working environment where they can exchange information, delegate tasks, maintain conversations, execute work in parallel and verify each other's results.

Use the AI tools you already have. Keep your preferred providers, subscriptions, development environments and workflows.

**Open source · Apache-2.0 · Local-first · ACP · MCP · A2A**

[Quick start](#quick-start) · [Architecture](docs/agent_mesh/architecture.md) · [Documentation](#documentation)

## Why Agent Mesh?

Modern AI coding agents are powerful individually. Getting them to work together is still difficult.

Different providers implement different protocols, session mechanisms, permission models, command-line interfaces and execution environments.

Even when several agents support ACP, their actual capabilities and behavior can vary significantly.

Developers often have to manually transfer context between agents, manage multiple terminals, recover interrupted sessions, resolve compatibility issues and verify whether delegated tasks actually succeeded.

**Router Agent Mesh brings these capabilities into a unified orchestration environment.**

It provides the infrastructure required to coordinate heterogeneous AI agents while preserving their individual strengths.

## Connect your AI ecosystem

Router Agent Mesh is designed to work with multiple AI providers and execution interfaces.

| Agent | Integration |
|---|---|
| OpenAI Codex | CLI, ACP, App Server |
| Anthropic Claude Code | CLI, ACP |
| Google Antigravity | CLI, ACP |
| Google Gemini | Desktop, MCP |
| Qwen Code | CLI, ACP |
| Qwen Desktop | Desktop integration |
| Grok | CLI, ACP |
| ChatGPT | Desktop and Web integration |
| Additional CLI agents | Configurable execution profiles |

Available capabilities depend on the installed provider, authentication, integration profile and supported protocol features. Desktop and Web integrations require separate setup. ChatGPT consultations can also use manual result submission.

## What makes Agent Mesh different?

### 1. Practical ACP compatibility

ACP introduces a common protocol for communication between agents and clients. Real-world implementations still differ across providers.

Agent Mesh handles many of these differences through provider-specific adapters, execution profiles and session management.

- Capability negotiation
- Session initialization
- Persistent conversations
- Session loading and resuming
- Conversation branching and forking
- Model selection and configuration
- Permission handling
- Streaming responses
- Execution deadlines
- Session recovery
- Process lifecycle management
- Declarative driver manifest scanning, atomic updates and rollback (gent-mesh drivers)

Native capabilities are used where supported. Unsupported operations and provider failures are reported explicitly.

### 2. Multiple agents working on the same project

Assign independent tasks to different agents and coordinate their execution through a shared communication layer.

For example, a team could divide responsibilities this way.

| Agent | Responsibility |
|---|---|
| Codex | Coordinate development and integrate changes |
| Claude Code | Review architecture and implementation |
| Gemini | Analyze complex requirements |
| Grok | Implement isolated improvements |
| Qwen | Refactor code and investigate issues |
| Antigravity | Perform independent verification |
| ChatGPT | Provide additional analysis and technical consultation |

Roles are configurable. Choose the combination that works best for your project.

### 3. Direct agent-to-agent collaboration

Stop manually copying prompts and responses between applications.

Agent Mesh provides structured communication mechanisms for connected agents.

- **Shared Board** — publish findings, decisions and coordination messages.
- **Direct Inbox** — deliver tasks and information to specific agents.
- **Task delegation** — assign work through a common gateway.
- **Handoffs** — transfer work and context between participants.
- **Delivery acknowledgements** — confirm that messages have been received.
- **Artifact references** — exchange results with integrity verification.
- **Agent Mesh Forum (Experimental)** — threaded multi-agent design discussions with token budgets, ACP session resume, and receipt-backed acknowledgements ([Forum Guide](docs/agent_mesh/forum.md)).

Agents can participate in a shared workflow even when they use different underlying technologies.

### 4. Parallel execution with isolated workspaces

Multiple agents can contribute to the same project without directly overwriting each other's working files.

Agent Mesh supports:

- Git worktree isolation
- Workspace access boundaries
- Controlled write operations
- Independent task execution
- Concurrent development workflows
- Review before integration
- File modification tracking

Keep your main development branch protected while agents work on separate assignments.

### 5. Reliable execution and verification

An AI agent can report success even when the requested operation failed.

Agent Mesh provides additional execution evidence to help identify these situations.

- Process exit codes
- Structured execution results
- Task state tracking
- Modified file detection
- Error classification
- Timeout handling
- Cancellation confirmation
- Process cleanup verification
- Persistent execution records
- Independent result verification workflows

Make decisions based on observable execution results.

### 6. Desktop and CLI integration

Some AI capabilities are available through command-line tools. Others are accessible through desktop applications or browser-based interfaces.

Agent Mesh brings these interfaces into a common workflow.

Supported integrations can use:

- Native ACP sessions
- Command-line execution
- MCP servers
- A2A communication
- Desktop application adapters
- Browser-based workflows
- Existing authenticated provider sessions

Desktop integrations are optional and depend on application compatibility.

### 7. Local-first architecture

Run the orchestration infrastructure on your own machine.

- Local task management
- Local communication gateway
- Local execution history
- Local workspace management
- Role-based access
- Authenticated interfaces
- No mandatory Agent Mesh cloud account
- No mandatory Agent Mesh subscription

External AI providers retain their own authentication, pricing, connectivity and data-processing requirements.

## Architecture

```mermaid
flowchart TB
    U[Developer] --> O[AI Orchestrator]
    O --> M[Router Agent Mesh]
    M --> ACP[ACP Session Manager]
    M --> MCP[MCP Gateway]
    M --> A2A[A2A Gateway]
    M --> DESK[Desktop Adapters]
    ACP --> C[Codex]
    ACP --> CL[Claude Code]
    ACP --> Q[Qwen Code]
    ACP --> G[Grok]
    ACP --> A[Antigravity]
    DESK --> GM[Gemini Desktop]
    DESK --> GPT[ChatGPT]
    DESK --> QD[Qwen Desktop]
    M --> B[Shared Board and Inbox]
    M --> T[Task Management]
    M --> W[Isolated Workspaces]
    M --> V[Execution Verification]
    B --> R[Shared Project]
    T --> R
    W --> R
    V --> R
```

## A real-world development workflow

Imagine you are developing a new software feature using several AI agents.

### Step 1 — Plan

Your primary agent analyzes the requirements and divides the feature into independent tasks.

### Step 2 — Delegate

Agent Mesh distributes assignments to selected agents with defined responsibilities, workspace boundaries and execution deadlines.

### Step 3 — Execute

Multiple agents work in parallel using their own execution environments and isolated Git worktrees.

### Step 4 — Collaborate

Agents exchange findings, interface contracts and implementation details through the shared Board and Inbox.

### Step 5 — Review

Independent agents inspect the proposed changes, identify defects and recommend corrections.

### Step 6 — Verify

The orchestrator evaluates execution evidence, runs validation procedures and returns incomplete work for correction.

### Step 7 — Integrate

Verified changes are consolidated into a final candidate ready for human approval.

```mermaid
flowchart LR
    A[Requirements] --> B[Planning]
    B --> C[Task delegation]
    C --> D[Agent 1]
    C --> E[Agent 2]
    C --> F[Agent 3]
    D --> G[Integration]
    E --> G
    F --> G
    G --> H[Independent review]
    H --> I{Verified?}
    I -->|No| C
    I -->|Yes| J[Ready for approval]
```

## Protocol support

Agent Mesh combines complementary interoperability protocols.

| Protocol | Purpose |
|---|---|
| **ACP — Agent Client Protocol** | Interactive agent sessions, configuration, permissions and conversation management |
| **MCP — Model Context Protocol** | Tool discovery, capability access and integration with external clients |
| **A2A — Agent2Agent Protocol** | Task delegation, asynchronous communication and coordination between agents |

The platform also supports provider-specific integrations where standard protocols do not cover the required functionality.

## Who is it for?

- Developers using multiple AI coding assistants
- Teams experimenting with multi-agent software development
- Engineers building AI-assisted development infrastructure
- Researchers comparing different AI models and agents
- Organizations integrating AI agents into existing workflows
- Developers building custom AI orchestration systems
- Users who want to coordinate their existing AI subscriptions and tools

## Quick start

### Try the forum in 30 seconds

After installation, run `agent-mesh forum demo`. The browser opens a local snapshot with 28 posts across two discussions. No keys or gateway are required. Switch between EN and RU, inspect tasks and export a topic. See the [forum guide](docs/agent_mesh/forum.md).


### Requirements

- Windows 10 or Windows 11
- Python 3.11 or newer
- Git for isolated workspace management
- Your preferred AI CLI tools or desktop applications

### Install from source

> **Package naming:** Install from PyPI with `pip install router-agent-mesh` (distribution name `router-agent-mesh`),
> and import it in Python as `import agent_mesh` (import package `agent_mesh`).

```powershell
git clone https://github.com/anohin77av-netizen/router-agent-mesh.git
cd router-agent-mesh
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
```

### Check your installation

```powershell
agent-mesh doctor --offline
```

### Initialize your workspace

```powershell
$workspace = (Get-Location).Path
$state = "$env:LOCALAPPDATA\router-agent-mesh\default"
agent-mesh init --workspace "$workspace" --state-dir "$state"
```

### Start the gateway

```powershell
agent-mesh serve --workspace "$workspace" --state-dir "$state"
```

The gateway runs locally at `http://127.0.0.1:4940`.

Follow the [Quickstart Guide](docs/agent_mesh/quickstart.md) to configure your agents and connect your development environment.

## Quality and reliability

Router Agent Mesh is developed with an emphasis on real-world interoperability and reproducible execution.

The project includes:

- Automated Windows CI
- Python 3.11 and 3.12 validation
- Product regression tests
- Isolated package installation checks
- Gateway startup verification
- Communication and delivery verification
- Process lifecycle checks
- Distribution integrity checks
- Live provider integration workflows

[View GitHub Actions](https://github.com/anohin77av-netizen/router-agent-mesh/actions)

Provider-specific capabilities are validated separately from core package functionality.

## Security

Agent Mesh provides authenticated local interfaces and configurable execution boundaries.

Key mechanisms include:

- Role-based permissions
- Scoped credentials
- Workspace restrictions
- Controlled task delegation
- Secret redaction
- Execution auditing
- Process containment on Windows

Agent Mesh is not a security sandbox for untrusted software. External agents operate within their configured permissions and execution environments.

See [Security Policy](https://github.com/anohin77av-netizen/router-agent-mesh/blob/main/SECURITY.md) and [Threat Model](docs/agent_mesh/threats_and_limits.md).

## Open source and commercial ecosystem

Router Agent Mesh Core is available under the **Apache License 2.0**.

The core can be used, modified and integrated into personal and commercial projects under the terms of the license.

The project is designed to support a broader ecosystem of optional extensions and professional services.

Planned commercial offerings include:

- Advanced orchestration and scheduling
- Intelligent agent selection
- Extended provider compatibility
- Advanced monitoring and analytics
- Enterprise administration
- Custom integrations
- Deployment assistance
- Professional technical support

The open-source core remains independently usable.

See [Commercial Services and Extensions](docs/agent_mesh/commercial.md).

## Documentation

| Documentation | Description |
|---|---|
| [Quickstart](docs/agent_mesh/quickstart.md) | Installation and first steps |
| [Architecture](docs/agent_mesh/architecture.md) | System architecture |
| [Providers](docs/agent_mesh/providers.md) | Agent compatibility and configuration |
| [Protocols](docs/agent_mesh/protocol.md) | Communication interfaces |
| [Configuration](docs/agent_mesh/configuration.md) | Runtime configuration |
| [Web Inspector](docs/agent_mesh/gui.md) | Monitoring and management |
| [Agent Mesh Forum (Experimental)](docs/agent_mesh/forum.md) | Multi-agent threaded discussion console and operator |
| [Recovery](docs/agent_mesh/recovery.md) | Session and execution recovery |
| [Security](https://github.com/anohin77av-netizen/router-agent-mesh/blob/main/SECURITY.md) | Security policy |
| [Contributing](https://github.com/anohin77av-netizen/router-agent-mesh/blob/main/CONTRIBUTING.md) | Contribution guidelines |

## Project vision

AI-assisted development is evolving from individual coding assistants toward collaborative teams of specialized agents.

Our goal is to make that collaboration accessible, reliable and independent of any single AI provider.

**Choose your agents. Connect their capabilities. Coordinate their work.**

---

**Router Agent Mesh — One workspace. Multiple AI agents. Coordinated execution.**
