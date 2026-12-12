# Security and operational boundaries

Router Agent Mesh is a local orchestration service, not a sandbox for arbitrary same-user code. It does not make a hostile CLI safe. Use a separate OS identity, container or separately verified sandbox when that boundary is required.

Keep the service on its default loopback endpoint. Store state and role-specific credentials outside source and leaf workspaces, with restrictive local permissions. Do not distribute real configuration or token stores with a bug report. Never put credentials in URLs or sample JSON.

The operator can request execution; workers and observers have narrower operations. A leaf's inherited context must not be discarded to recover operator privileges. Board reporting is distinct from execution delegation. Authoritative role/depth checks belong to the server as well as the adapters.

Unknown identity, failed queries and incomplete tree evidence must fail closed. Process IDs alone are not termination authority. A CLI result does not prove cleanup, and confirmed process cleanup does not independently prove that the requested work is correct.

Windows Job containment covers the processes enrolled in that Job and their covered descendants. Already running services, unrelated IPC/COM processes, external side effects and OS failures require their own accounting. Unsupported containment must be reported explicitly. Do not claim hard real-time process death at a deadline.

For a suspected issue, send the maintainer a private report through the repository host's available private reporting channel. If none is configured, ask the owner for a private contact before sharing exploit details. Include the version/source manifest, platform, a minimal harmless reproducer, observed versus expected result, and redacted logs. Do not attach live tokens or account data. No unconfigured email address or response-time guarantee is implied.

Until a final independent acceptance receipt is available for a build, treat it as a candidate and avoid unattended production use.
