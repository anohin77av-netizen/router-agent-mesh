# Contributing

Use an isolated branch/worktree and read the product's current design and task contract. Keep unrelated edits intact. One writer owns a runtime module at a time.

Install development tools with `python -m pip install '.[dev]'`. Run scoped tests with `python -m pytest -c pyproject.toml tests/product -q -p no:cacheprovider`; use a local `--basetemp` if Windows denies access to its default temporary directory. Run only one full pytest suite at a time.

For a defect, first add a countertest that fails on the actual public path. Keep existing tests and assertions. Report the command, exit code, exact candidate hash, raw evidence and any checks not run. Do not label a timeout, incomplete response or a passing mock as a successful live lifecycle check.

Runtime code must stay free of mandatory third-party Python dependencies. Keep public SDK/CLI behavior explicit and verify unfamiliar API contracts against primary documentation. A new provider must preserve argv, output and exit status, implement bounded cancellation/cleanup evidence, and report an uncertain launch without automatic replay.

Never commit credentials, token files, runtime state or private task artifacts. Use the source-proposal builder for review bundles. Do not publish, tag, push or merge without the project owner's instruction.

Submit licensing-compatible changes under Apache-2.0. Preserve applicable notices and describe any external code provenance.
