# Changelog

## 0.1.0 — release candidate

- Included the missing core subpackages, `agent_mesh/storage/*.sql` migrations, and declared the gateway dependencies.
- Added real installed-wheel startup, SQLite storage migration initialization, Board readback and Inbox acknowledgement to Windows CI.
- Documented the boundary between the Apache-2.0 core, optional paid extensions and support.

- Extracted the standalone `agent_mesh` package from the router bus implementation.
- Added explicit packaging, console-script metadata, isolated-install checks and an allowlisted source-proposal builder.
- Documented provider selection, credentials, process evidence, quarantine/reconciliation and the local trust boundary.

Lifecycle, protocol and live platform acceptance are recorded against the final build's manifest. This candidate entry does not assert that unfinished checks have passed.
