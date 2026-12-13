# Changelog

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
