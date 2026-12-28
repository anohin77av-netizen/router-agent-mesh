# Changelog

## Unreleased

## [0.4.12]

- Combine `--compact-results` with MCP discovery profiles, support the `compact` alias and retain full `get_task` evidence.
- Preserve bounded rejection findings and failed test summaries across artifact publication. Redact diagnostic text before clipping.
- Pin source line endings across platforms.

## 0.4.9

- Load a local adaptive core and narrow ACP task tools and skill instructions per assignment.

- Keep explicit compact profiles bounded during incomplete discovery. Report missing discovery tools in MCP metadata.

- Share bridge argument validation with Router client migration. Keep existing runtime defaults.
- Include post-0.4.6 fixes through ded047a for read-only evidence, ACP cancellation and commit checks.

## 0.4.6

- Test clean wheel installs on Linux and Windows with Python 3.11 and 3.12. Gate PyPI publishing on CI and a matching version tag.

- Include 21D bounded permission history, scratch scope checks, recovery and local timing.
- Separate ambient credentials by ACP profile. Retire canceled writers with pool cleanup evidence.
- Bind StageKit exemptions to gateway profiles and add typed PowerShell command checks.
- Add an opt-in Windows AppContainer pilot for disposable workers and isolated pytest.
- Extend worker access diagnostics for linked trees, operator profiles and private files.

- Guard trusted checkers with a minimal environment and supervised cleanup. Detect changed roots before dispatch.
- Add an optional Linux direct execution mode with an empty isolated workspace and deny unsupported strict routes.
- Version the forum, lease and stage digest schemas. Guard verification on old clients and support offline SQLite snapshots.
- Preserve missing Gateway runs for operator recovery. Report stuck dependencies and clamp capacity after policy changes.
- Share inactivity classification across watchdog and reconciliation. Validate malformed RPC envelopes and nested input.

- Scope offline MCP tool lists to the current request and credentials. Bound cache age and expose read-only control schemas in minimal mode.
- Limit ChatGPT Desktop generation detection to current-turn status labels and stop controls. Preserve ordinary reply sentences and handle split duration labels.
- Exclude home, credential and state directories from file-based workspace grants.
- Ignore submodules in GUI summaries and check Git trust before desktop diff summaries.
- Reconcile verified attempt results on late cancellation before SQLite settles.
- Reject successful completion when the receipt says no process was launched.
- Prevent delayed pool snapshots from replacing newer or shutdown observations.
- Preserve cancellation and deadline outcomes even when a stopped child exits with code zero.
- Reserve each attempt before writing input. Persist early cancellation and reconcile legacy stop records.
- Report POSIX close failures in `close_errors`. A closed handle alone does not confirm an empty process group.
- Keep managed Qwen bootstrap records separate from Guardian metadata. Reject a missing configured Guardian.

## 0.4.5

- Add the 3-contour **SmartBuffer** (`agent_mesh/permission_buffer.py`) and `balanced`/`smart` script policies: lazy warm static PowerShell `Parser::ParseInput` equivalence (with cold-start `startup_timeout_s=8.0` for CI), workspace-scratch `Out-File`/`Tee-Object` staging, volatile-ID-stripped `effect_digest` memoization, and unanswered-timeout circuit breaking.
- Harden PowerShell script containment against comment-quote smuggling and Unicode lookalike spoofing, tighten `.cmd` shim safety, resolve DSH Node paths, sanitize MCP wire names, and scrub nested Windows paths from export bundles.
- Ignore generated oversized-answer files in `scratch/artifacts` when verifying read-only calls. Every other path stays guarded.

## 0.4.4

- Accept DirectML execution proofs alongside CUDA in the GPU profile contract.
- Drain a bounded part of the unread request body after early HTTP rejections. Clients on Windows now receive the status instead of a connection reset.

## 0.4.2

- Require explicit additional write roots, handle BOM-prefixed configuration and reject malformed JSON.
- Bound wait-any timeouts and report unavailable ChatGPT desktop initialization.

## 0.4.1

- Match process dispatch with the declared capability and reject unregistered operations under StageKit.
- Bind assignments to immutable kit contents. Reissue legacy assignments without a digest.
- Check stage epochs, session-bound release, artifact boundaries and exclusive gateway ownership.
- Require expected_rev for remote assignments. Validate MCP identifiers on discovery and invocation.

## 0.4.0

- Preserve task and session bindings through modular MCP discovery. Prefer the conversation header on calls.
- Route stage control methods through A2A 1.0 and reject empty stage policy scopes at startup.
- Support named compositions and trusted directories of JSON kit definitions, with duplicate and cycle checks.
- Keep existing SQLite rows and single-kit assignments compatible. Close the active assignment before changing tasks.

## 0.3.0

- **Forum v10 & v10.1**: Added structured multi-agent forum (`agent-mesh forum demo`), `budget_usd`/token control, delivery diagnostics (`latency_s` + sanitized `detail`), offline `tiktoken` fallback, and zero-XSS fenced code blocks & `#seq` jump links.
- **POSIX Portability (Levels 0 & 1)**: Added cross-platform importability (`platform_paths.py`, Ubuntu CI `test-posix`) and the POSIX process containment backend (`posix_containment.py`, `/proc/<pid>/stat` + `pidfd_open` + `PosixContainmentJob`).
- **Packaging & Release Hygiene**: Added `[project.urls]` metadata, PyPI package naming note (`router-agent-mesh` vs `agent_mesh`), and release manifest deduplication.

## 0.2.0

- Added declarative CLI/ACP/A2A driver manifest (`agent_mesh/drivers/`), `agent-mesh drivers status|scan|apply|rollback` commands, live HTTP policy/driver hot-reload (`/internal/governance/reload-policy` with `reload_drivers: true`), and the GUI Drivers panel (`GET /gui/api/drivers`).
- Added per-agent ACP capability staging (`known_session_capabilities`) plus `additionalDirectories` and `session/delete` support in `AcpClient`.
- Updated the standalone public landing documentation (`README.md` and `docs/agent_mesh/README.md`) with architecture/workflow Mermaid diagrams and multi-provider ACP compatibility details.

## 0.1.0 — release candidate

- Included the missing core subpackages, `agent_mesh/storage/*.sql` migrations, and declared the gateway dependencies.
- Added real installed-wheel startup, SQLite storage migration initialization, Board readback and Inbox acknowledgement to Windows CI.
- Documented the boundary between the Apache-2.0 core, optional paid extensions and support.

- Extracted the standalone `agent_mesh` package from the router bus implementation.
- Added explicit packaging, console-script metadata, isolated-install checks and an allowlisted source-proposal builder.
- Documented provider selection, credentials, process evidence, quarantine/reconciliation and the local trust boundary.

Lifecycle, protocol and live platform acceptance are recorded against the final build's manifest. This candidate entry does not assert that unfinished checks have passed.
