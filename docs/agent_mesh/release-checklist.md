# Release Verification Checklist

Before publishing or redistributing a Router Agent Mesh release candidate:

## Static & Build Checks
- [ ] Clean package build: `python scripts/build_mesh_release.py --output-dir dist/release` produces expected archives.
- [ ] Wheel inspection: wheel contains ONLY `agent_mesh/` and `.dist-info/` files (zero `router_shared`, CAD, GPU, or test artifacts).
- [ ] Entrypoints verified: `agent-mesh`, `agent-mesh-mcp`, `agent-mesh-acp` present in `entry_points.txt`.
- [ ] Checksum manifest: `SHA256SUMS.txt` accurately records hashes for all distribution artifacts.
- [ ] Standalone source proposal archive excludes `.git`, `.worktrees`, credentials, tokens, and caches.

## Test Verification
- [ ] Product test suite: `python -m pytest -c pyproject.toml tests/product -v` passes completely.
- [ ] Isolated venv test: wheel installed in clean environment with cleared `PYTHONPATH` imports `agent_mesh`.
- [ ] Run scripts/verify_mesh_install.py with the isolated interpreter and -I on Python 3.11 and 3.12. Require successful imports, pip check, offline doctor, a READY gateway, Board readback, matching Inbox ACK, and storage SQL migration initialization.
- [ ] Security checks: no plain-text bearer tokens appear in logs, docs, or health endpoints (MK7 compliance).

## Licensing & Metadata
- [ ] Review docs/agent_mesh/commercial.md. Confirm no paid extensions, private code or customer files are in the public archives.
- [ ] Full authoritative Apache-2.0 license text in `LICENSE`.
- [ ] Proper attribution in `NOTICE`.
- [ ] Accurate changelog in `CHANGELOG.md`.
- [ ] Security reporting guidance in `SECURITY.md`.
