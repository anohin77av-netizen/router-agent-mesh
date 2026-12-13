# Core distribution and commercial services

The Router Agent Mesh core is distributed under Apache-2.0. See LICENSE and NOTICE.
The standalone wheel includes the local gateway, role-based credentials, task
storage, Board and Inbox, and CLI, MCP and ACP entry points. Start with a clean
Python environment and run the installed verification script described below.

## Planned commercial offerings

These services and extensions are under consideration for future releases.

- Advanced orchestration and scheduling
- Intelligent agent selection
- Extended provider compatibility
- Advanced monitoring and analytics
- Enterprise administration
- Custom integrations
- Deployment assistance
- Professional technical support

## Separate products

Paid extensions and support are separate offerings. No purchase, license server,
vendor account or extension is required for the local core checks. This candidate
includes no paid extension, billing client or entitlement checks. Provider CLIs,
model access, and the full Router workstation integrations are separate installs.
A standalone install does not provide the workstation's 42-capability catalog,
Shared MCP broker, CAD integrations or GPU services.

Use a separate distribution, repository, terms, dependency inventory and
compatibility matrix for each commercial extension. Document its data destinations
and required permissions. Test the core with the extension absent, enabled and
removed before releasing an extension. Support scope, pricing and service levels
are defined only by an accepted support agreement. No service level is bundled
with the public core.

## Verify the installed core on Windows

Run from the standalone source root with exactly one wheel in dist/release.

```powershell
$ErrorActionPreference = 'Stop'
$wheel = @(Get-ChildItem dist/release/*.whl)
if ($wheel.Count -ne 1) { throw 'Expected one release wheel' }
$dir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python -m venv $dir
if ($LASTEXITCODE) { throw 'venv failed' }
$py = Join-Path $dir 'Scripts/python.exe'
& $py -I -m pip install $wheel[0].FullName
if ($LASTEXITCODE) { throw 'installation failed' }
& $py -I scripts/verify_mesh_install.py
if ($LASTEXITCODE) { throw 'installed core verification failed' }
```

The check creates temporary local state, starts an isolated loopback gateway,
checks offline diagnostics, runs pip check as a registered task, verifies process cleanup, reads back a Board post and acknowledges its own
Inbox delivery. It does not dispatch a model or access a production workspace.
Use the normal online doctor on a workstation configured for Shared MCP.

Only distribute the reviewed core archives. Never upload the Router checkout,
runtime state, verification environment, provider credentials or customer work.
Verify SHA256SUMS.txt against the exact files approved for publication.
