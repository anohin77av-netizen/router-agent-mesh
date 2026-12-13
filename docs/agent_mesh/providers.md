# Execution Providers

Router Agent Mesh supports two explicit execution providers: `direct` and `qwen`.

## Adapter Support Matrix

Windows means Windows 10/11. Ubuntu CI checks experimental POSIX/Linux
Containment Level 1 only as a platform capability. It does not certify Linux
support for individual clients. CLI coverage below refers to shared offline
tests. No dated live provider run is documented for this release.

| Adapter | Transport | Platform Support | CI Coverage | Last Live-Verified |
|---|---|---|---|---|
| Codex CLI | Headless CLI, emulated ACP | Windows | Headless adapter tests | Manual / undated |
| Claude Code CLI | CLI or configured ACP bridge | Windows | Shared ACP tests | Manual / undated |
| Grok CLI | Headless CLI | Windows | Shared process tests | Manual / undated |
| Antigravity (`agy`) CLI | Headless CLI, optional native ACP over stdio | Windows | Shared process and ACP tests | Manual / undated |
| DSH CLI | Headless CLI | Windows | Shared process tests | Manual / undated |
| Qwen CLI/ACP | CLI or ACP over stdio | Windows | Shared ACP tests | Manual / undated |
| Gemini Desktop UIA | Windows UI Automation | Windows, experimental | No live CI | Manual / UIA fragile |
| ChatGPT Desktop/Web | Desktop or browser UI, manual submission | Windows, experimental | No live CI | Manual / UI fragile |
| Qwen Desktop CDP | Chrome DevTools Protocol | Windows, experimental | No live CI | Manual / CDP fragile |

UIA depends on accessible control names and the application control tree.
CDP and web automation depend on the page DOM. After client updates, check
the selected conversation, send a harmless prompt and verify the captured reply.

## Explicit Selection Rule

Select `--provider direct` or `--provider qwen`; the CLI default is `direct`.
The mesh **never silently falls back or retries across providers** if a launch encounters an error.

## 1. Direct Provider (`direct`)

The direct provider launches processes directly on the local machine within an isolated Windows Job Object:
- Spawns an attempt launcher using Python standard library subprocess tools.
- Creates the child atomically inside a dedicated named Windows Job Object (`Local\RouterAgentMesh_{nonce}`).
- Captures `child_stdout.bin` and `child_stderr.bin` directly.
- Guardian enforces monotonic execution timeouts.
- Ideal for general CLI agent execution, test running (`pytest`), and local tools.
- Standard-library only; no external AI services or daemon processes required.

## 2. Qwen Provider (`qwen`)

The Qwen provider routes execution requests through a local HTTP shell bridge managed by `QwenServeSupervisor`:
- Supervisor manages a long-lived local `qwen serve` daemon on loopback.
- Commands cross the HTTP bridge as structured JSON-RPC argv payloads.
- **Model-Free Transport**: The Qwen daemon is used purely as a local execution shell transport. It does **not** invoke Qwen LLM models, generate tokens, or rewrite prompts.
- Provides session pooling per working directory (up to 8 concurrent slots with bounded queue limits).
- Requires `qwen` CLI installed in PATH.

## CLI protocol capabilities

Execution provider and agent protocol are separate choices. A successful command
launch does not establish native session continuation or interactive permissions.

| Profile/path | Protocol | Continuation and permission boundary |
|---|---|---|
| Builtin Cursor | Emulated ACP over a headless CLI invocation | New CLI per prompt; no native conversation continuity or ACP permission callbacks |
| Builtin Codex | Emulated ACP over `codex exec -s read-only` | New CLI per prompt; same limits as the Cursor wrapper |
| Builtin AGY/Grok/DSH | Configured headless command | Not native ACP; inspect actual installed CLI capabilities before selecting another route |
| Explicit native AGY ACP profile | Agent's own ACP stdio service | Persistent native session only when the configured executable actually offers it; permissions depend on that CLI's active policy |
| Qwen shell provider | Model-free transport | Tool-provider route, not another planning/model agent |

`agent-mesh agents list` shows configured claims; `agents probe` tests the selected
profile's transport. Neither an installed binary nor a zero exit from a smoke
establishes all capabilities. The builtin AGY profile remains headless; choosing a
native ACP path requires an explicit trusted profile and real handshake/turn probes.
Account-wide automatic approvals may suppress asks even in native ACP mode.

## Cursor trust and configurable leaf timeout

Cursor's adapter defaults to **no workspace trust**. If Cursor rejects the copied
workspace with `Workspace Trust Required`, a trusted local caller may opt in for
that exact existing directory. The adapter accepts:

```text
--agent cursor --trust-workspace C:\work\project --cli-timeout-s 180
```

Set the adapter process cwd to `C:\work\project`; a mismatching directory is
rejected before dispatch. These flags belong to the trusted profile argv, never
to the model prompt or browser-supplied raw argv. Trust is Cursor-only, adds
`--trust` to this invocation and preserves `-p --mode plan`; it does not modify a
global trust file. Omit `--trust-workspace` to retain the default refusal.

For example, local Python code can configure a copied workspace explicitly:

```python
from pathlib import Path
from agent_mesh.agent_profiles import get_default_profiles
from agent_mesh.acp_client import AcpClient

workspace = Path("C:/work/project").resolve()
state = Path("C:/mesh-private-state").resolve()
profile = get_default_profiles()["cursor"]
profile.argv += ["--trust-workspace", str(workspace), "--cli-timeout-s", "180"]
client = AcpClient(profile, run_dir=state / "cursor-run", workspace=workspace,
                   turn_budget_s=200)
try:
    client.initialize()
    receipt = client.prompt("Read the project README and summarize its entry points.")
finally:
    client.close()
```

Each run directory must be new. The adapter's leaf subprocess timeout defaults to
90 seconds and accepts any finite positive explicit `--cli-timeout-s`. Configure
it separately from the owning ACP turn/session budget; changing one clock does
not silently change another. Nonzero CLI exits, stderr and partial timeout output
are retained in the ACP error response. There is no universal 620-second ceiling;
execution/turn/session policy maxima, Qwen shell RPC limits, and delivery slack
are distinct constraints. A live native ACP CLI bypasses this headless adapter and
uses its own supported lifecycle and client budget policy.

## AGY native ACP: pin the actual model

An interactive AGY session, a headless `-p` invocation and an ACP session can
select different default models. Record the executable, version, argv and the
`session/new` model inventory. Do not infer ACP readiness from the interactive
banner, or generalize one model's error to every AGY route.

The local acceptance run on 2026-11-10 used AGY 1.5.4 and explicitly selected
`gemini-3.8-flash-high` through the native `session/set_model` method. That route
produced a real permission request, which the browser operator approved before
the same turn continued. The ACP default model had returned a location error;
another advertised model returned a quota error. Those are distinct outcomes.
Availability is account and environment dependent; probe the current session.

With an installed CLI that advertises these flags, a trusted profile can pin
the model at process startup as well:

```text
agy --model gemini-3.8-flash-high acp --stdio --sandbox
```

Verify the selected model in the handshake/session response; if needed, send
`session/set_model` with the real `sessionId` and advertised `modelId`. Never
change the user's account, global grants or proxy configuration to repair a
probe. A permission callback must actually arrive: a prompt asking the model to
request approval, or a pre-created permission row, is not proof.

For Codex-hosted read-only review, launch AGY outside the Codex execution sandbox
with its existing profile and an exact disposable copy outside the repository.
AGY's own `--sandbox` flag is a separate setting. Preserve raw events and source
hashes; an authentication timeout inside a restricted launcher is not proof that
the account needs another login. Neither mode alone proves OS-level isolation.

For source-worktree probes, set `PYTHONPATH` in the environment inherited by
children and assert the resolved `agent_mesh.__file__` before dispatch. A parent
`sys.path.insert` is not inherited by child interpreters. Put review snippets in
`review_target/`, separate from the package import root. For installed-wheel
acceptance do the opposite: clear `PYTHONPATH`, run outside the repository and
assert that the import resolves inside the clean environment.
