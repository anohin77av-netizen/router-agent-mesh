"""Build script for Router Agent Mesh standalone release.

Builds:
1. Pure Python wheel (`router_agent_mesh-0.4.12-py3-none-any.whl`)
2. Source distribution (`router_agent_mesh-0.4.12.tar.gz`)
3. Allowlisted standalone source archive (`router-agent-mesh-0.4.12-source.zip`)

Verifies:
- Wheel contains ONLY `agent_mesh` files and `.dist-info` metadata.
- Wheel strictly excludes `router_shared`, CAD, GPU, credentials, artifacts.
- Generated archives match their recorded SHA-256 checksums in SHA256SUMS.txt.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from typing import Any

_SCRIPT_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPT_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_REPO_ROOT))
from agent_mesh import __version__ as MESH_VERSION  # noqa: E402

FORBIDDEN_WHEEL_SUBSTRINGS = (
    "router_shared",
    "tool_broker",
    "integrations",
    "artifacts",
    "kompas",
    "onnx",
    "torch",
    "cad",
    "gpu",
    ".token",
    "credentials",
    "node_modules",
    "playwright",
)

REQUIRED_WHEEL_MODULES = (
    "agent_mesh/posix_containment.py",
    "agent_mesh/__init__.py",
    "agent_mesh/cli.py",
    "agent_mesh/gui_server.py",
    "agent_mesh/gui_viewmodel.py",
    "agent_mesh/allowed_roots.py",
    "agent_mesh/gui/__init__.py",
    "agent_mesh/gui/git_trust.py",
    "agent_mesh/gui/sanitization.py",
    "agent_mesh/gui/sqlite_readers.py",
    "agent_mesh/acp/__init__.py",
    "agent_mesh/acp/sanitization.py",
    "agent_mesh/acp/update_parser.py",
    "agent_mesh/gui_assets/index.html",
    "agent_mesh/gui_assets/app.js",
    "agent_mesh/gui_assets/style.css",
    "agent_mesh/forum.py",
    "agent_mesh/forum_operator.py",
    "agent_mesh/forum_transport.py",
    "agent_mesh/forum_web.py",
    "agent_mesh/gui_assets/forum.html",
    "agent_mesh/gui_assets/forum.js",
    "agent_mesh/gui_assets/forum.css",
    "agent_mesh/forum_context.py",
    "agent_mesh/forum_export.py",
    "agent_mesh/forum_demo.py",
    "agent_mesh/platform_paths.py",
    "agent_mesh/windows_worker.py",
    "agent_mesh/gui_assets/demo_fixture.json",
    "agent_mesh/qwen_detach_spawn.py",
    "agent_mesh/runtime_config.py",
    "agent_mesh/task_store.py",
    "agent_mesh/a2a_mk4_gateway.py",
    "agent_mesh/gateway/__init__.py",
    "agent_mesh/gateway/cli_options.py",
    "agent_mesh/gateway/constants.py",
    "agent_mesh/gateway/skills_execution.py",
    "agent_mesh/gateway/acp_dispatch_mixin.py",
    "agent_mesh/gateway/jsonrpc_router.py",
    "agent_mesh/gateway/http_server.py",
    "agent_mesh/bus_config.py",
    "agent_mesh/bus_lifecycle.py",
    "agent_mesh/gateway_contract_hook.py",
    "agent_mesh/mcp_stdio_base.py",
    "agent_mesh/redaction.py",
    "agent_mesh/rejection.py",
    "agent_mesh/router_bus_mcp.py",
    "agent_mesh/router_bus_mcp_bridge.py",
    "agent_mesh/unified_telemetry.py",
    "agent_mesh/contracts/capability_catalog.py",
    "agent_mesh/contracts/capability_record_1.0.0.json",
    "agent_mesh/contracts/execution_contracts.py",
    "agent_mesh/drivers/__init__.py",
    "agent_mesh/drivers/manifest.json",
    "agent_mesh/drivers/registry.py",
    "agent_mesh/drivers/scanner.py",
    "agent_mesh/drivers/applier.py",
    "agent_mesh/hooks/__init__.py",
    "agent_mesh/hooks/contract_models.py",
    "agent_mesh/hooks/contract_builders.py",
    "agent_mesh/hooks/contract_scope.py",
    "agent_mesh/hooks/contract_discovery.py",
    "agent_mesh/hooks/policy_reload.py",
    "agent_mesh/hooks/stage_kit_bridge.py",
    "agent_mesh/hooks/idempotency_replay.py",
    "agent_mesh/hooks/dispatch_lifecycle.py",
    "agent_mesh/handoff_adapter.py",
    "agent_mesh/handoff/__init__.py",
    "agent_mesh/handoff/models.py",
    "agent_mesh/handoff/parsers.py",
    "agent_mesh/handoff/store.py",
    "agent_mesh/handoff/runners.py",
    "agent_mesh/handoff/reconciler.py",
    "agent_mesh/storage/ledger_init.py",
    "agent_mesh/storage/execution_ledger.sql",
    "agent_mesh/storage/0002_authority_epochs.sql",
    "agent_mesh/registry/app_registry.py",
    "agent_mesh/registry/loader.py",
    "agent_mesh/adapters/persistent_staging.py",
    "agent_mesh/adapters/worktree_verifier.py",
)

ALLOWLIST_PATTERNS = (
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "NOTICE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".github/workflows/agent-mesh.yml",
    ".github/workflows/publish.yml",
    "agent_mesh/*.py",
    "agent_mesh/contracts/*.py",
    "agent_mesh/gateway/*.py",
    "agent_mesh/handoff/*.py",
    "agent_mesh/gui/*.py",
    "agent_mesh/acp/*.py",
    "agent_mesh/contracts/*.json",
    "agent_mesh/drivers/*.py",
    "agent_mesh/drivers/*.json",
    "agent_mesh/hooks/*.py",
    "agent_mesh/storage/*.py",
    "agent_mesh/storage/*.sql",
    "agent_mesh/registry/*.py",
    "agent_mesh/adapters/__init__.py",
    "agent_mesh/adapters/persistent_staging.py",
    "agent_mesh/adapters/worktree_verifier.py",
    "agent_mesh/adapters/stateless_adapter.py",
    "agent_mesh/gui_assets/*.html",
    "agent_mesh/gui_assets/*.js",
    "agent_mesh/gui_assets/*.css",
    "agent_mesh/gui_assets/*.json",
    "scripts/build_mesh_release.py",
    "scripts/verify_mesh_install.py",
    "scripts/open_forum.cmd",
    "scripts/acceptance/probe_mesh_gui.py",
    "scripts/acceptance/gui_core_v3_fixture.py",
    "scripts/acceptance/gui_fixture_transition.py",
    "scripts/acceptance/probe_gui_core_v3.py",
    "scripts/acceptance/mesh_gui_browser_runner.cjs",
    "scripts/acceptance/gui_browser_tools/package.json",
    "scripts/acceptance/gui_browser_tools/package-lock.json",
    "tests/product/*.py",
    "tests/product/**/*.py",
    "tests/product/gui_browser.spec.js",
    "tests/product/permission_cases.json",
    "docs/agent_mesh/*.md",
    "docs/agent_mesh/**/*.md",
    "examples/agent_mesh/*",
    "examples/agent_mesh/**/*",
)

DENYLIST_PATTERNS = (
    "agent_mesh/registry/kompas_pipe_plugin.py",
    "*.pyc",
    "*.pyo",
    "__pycache__/*",
    "*/__pycache__/*",
    "*.token",
    "*.tmp",
    "*gateway_tokens.json*",
    ".git/*",
    ".worktrees/*",
    "artifacts/*",
    "build/*",
    "dist/*",
    "node_modules/*",
    "*/node_modules/*",
    "*.exe",
    "*.dll",
    "*.egg-info/*",
    "router_shared/*",
    "tool_broker/*",
    "integrations/*",
)


def compute_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def standalone_readme(repo_root: Path) -> str:
    """Rebase sibling documentation links for the standalone root landing page."""
    text = (repo_root / "docs/agent_mesh/README.md").read_text(encoding="utf-8")
    return re.sub(r"\]\(([A-Za-z0-9_-]+\.md(?:#[^)]*)?)\)",
                  r"](docs/agent_mesh/\1)", text)


def _stage_allowlisted_tree(repo_root: Path, stage_dir: Path) -> list[str]:
    staged: list[str] = []
    skip_dirs = {".git", ".worktrees", "__pycache__", "build", "dist", ".venv", "artifacts", "node_modules"}
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for file in files:
            full_path = Path(root) / file
            rel_norm = str(full_path.relative_to(repo_root)).replace("\\", "/")
            if is_path_allowlisted(rel_norm):
                dst = stage_dir / rel_norm
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(full_path, dst)
                staged.append(rel_norm)
    # The monorepo README describes Router/CAD, not this standalone distribution.
    (stage_dir / "README.md").write_text(standalone_readme(repo_root), encoding="utf-8")
    manifest_in = "\n".join([
        "include LICENSE NOTICE README.md CHANGELOG.md CONTRIBUTING.md SECURITY.md pyproject.toml",
        "include scripts/build_mesh_release.py scripts/verify_mesh_install.py scripts/open_forum.cmd",
        "graft agent_mesh/gui_assets",
        "include agent_mesh/contracts/*.json",
        "include agent_mesh/drivers/*.json",
        "include agent_mesh/storage/*.sql",
        "graft docs/agent_mesh",
        "graft tests/product",
        "graft scripts/acceptance",
        "graft examples/agent_mesh",
        "global-exclude __pycache__ *.py[cod] *.token *node_modules* *.exe *.dll",
        "",
    ])
    (stage_dir / "MANIFEST.in").write_text(manifest_in, encoding="utf-8")
    return staged


def build_wheel_and_sdist(repo_root: Path, dist_dir: Path, no_isolation: bool = True) -> tuple[Path, Path]:
    dist_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mesh_release_stage_") as tmp_stage_str:
        stage_dir = Path(tmp_stage_str)
        _stage_allowlisted_tree(repo_root, stage_dir)
        cmd = [sys.executable, "-m", "build", "--outdir", str(dist_dir)]
        if no_isolation:
            cmd.append("--no-isolation")
        cmd.append(str(stage_dir))

        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"Build failed (exit {result.returncode}):\n{result.stderr}\n{result.stdout}")

    wheels = list(dist_dir.glob(f"router_agent_mesh-{MESH_VERSION}-*.whl"))
    sdists = list(dist_dir.glob(f"router_agent_mesh-{MESH_VERSION}*.tar.gz"))

    if not wheels:
        raise FileNotFoundError(f"Expected wheel not found in {dist_dir}")
    if not sdists:
        raise FileNotFoundError(f"Expected sdist not found in {dist_dir}")

    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError("Ambiguous output directory: use a fresh directory for this build")
    return wheels[0], sdists[0]


def verify_wheel_contents(wheel_path: Path) -> list[str]:
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()

    if len(names) != len(set(names)):
        raise ValueError("Duplicate wheel entries")
    # 1. Check all files belong to agent_mesh or dist-info
    for name in names:
        norm = name.replace("\\", "/")
        if not (
            norm.startswith("agent_mesh/")
            or norm.startswith(f"router_agent_mesh-{MESH_VERSION}.dist-info/")
        ):
            raise ValueError(f"Wheel contains disallowed root entry: {name}")

        if norm.startswith("agent_mesh/") and not is_path_allowlisted(norm):
            raise ValueError(f"Unexpected core package file: {name}")
        norm_lower = norm.lower()
        for forbidden in FORBIDDEN_WHEEL_SUBSTRINGS:
            if forbidden in norm_lower:
                raise ValueError(f"Wheel contains forbidden substring '{forbidden}': {name}")

    # 2. Check required files
    norm_set = {n.replace("\\", "/") for n in names}
    for req in REQUIRED_WHEEL_MODULES:
        if req not in norm_set:
            raise ValueError(f"Required module '{req}' missing from wheel archive")

    for required in ("LICENSE", "NOTICE"):
        if not any(n.endswith(".dist-info/licenses/" + required) for n in norm_set):
            raise ValueError(f"Missing wheel license file: {required}")

    # 3. Check entry points in metadata
    entry_point_names = [n for n in norm_set if n.endswith("entry_points.txt")]
    if not entry_point_names:
        raise ValueError("Missing entry_points.txt in wheel dist-info")

    with zipfile.ZipFile(wheel_path, "r") as zf:
        ep_content = zf.read(entry_point_names[0]).decode("utf-8")

    if "agent-mesh = agent_mesh.cli:main" not in ep_content:
        raise ValueError("entry_points.txt missing agent-mesh entry point")
    if "agent-mesh-mcp = agent_mesh.router_bus_mcp:main" not in ep_content:
        raise ValueError("entry_points.txt missing agent-mesh-mcp entry point")
    if "agent-mesh-acp = agent_mesh.acp_a2a_bridge:main" not in ep_content:
        raise ValueError("entry_points.txt missing agent-mesh-acp entry point")

    return names


def _glob_match(norm: str, pattern: str) -> bool:
    """Match a POSIX relative path against an allowlist glob, supporting ** across depths."""
    pat_parts = pattern.split("/")
    if "**" not in pat_parts:
        return norm.count("/") == pattern.count("/") and fnmatch.fnmatchcase(norm, pattern)
    norm_parts = norm.split("/")

    def _match(ni: int, pi: int) -> bool:
        while pi < len(pat_parts):
            pat = pat_parts[pi]
            if pat == "**":
                while pi + 1 < len(pat_parts) and pat_parts[pi + 1] == "**":
                    pi += 1
                if pi + 1 == len(pat_parts):
                    return True
                return any(_match(k, pi + 1) for k in range(ni, len(norm_parts) + 1))
            if ni >= len(norm_parts) or not fnmatch.fnmatchcase(norm_parts[ni], pat):
                return False
            ni += 1
            pi += 1
        return ni == len(norm_parts)

    return _match(0, 0)


def is_path_allowlisted(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    if norm.startswith("agent_mesh/gui_assets/") and norm.endswith(".json"):
        return norm == "agent_mesh/gui_assets/demo_fixture.json"
    # Check denylist first
    for deny in DENYLIST_PATTERNS:
        if fnmatch.fnmatch(norm, deny):
            return False

    # Check allowlist
    for allow in ALLOWLIST_PATTERNS:
        if _glob_match(norm, allow):
            return True

    return False


def create_source_archive(repo_root: Path, archive_path: Path) -> Path:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    added_files: list[str] = []
    skip_dirs = {".git", ".worktrees", "__pycache__", "build", "dist", ".venv", "artifacts", "node_modules"}

    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(repo_root):
            # Prune skipped directories
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for file in files:
                full_path = Path(root) / file
                rel_path = full_path.relative_to(repo_root)
                rel_norm = str(rel_path).replace("\\", "/")

                if is_path_allowlisted(rel_norm):
                    if rel_norm == "README.md":
                        zf.writestr(rel_norm, standalone_readme(repo_root))
                    else:
                        zf.write(full_path, arcname=rel_norm)
                    added_files.append(rel_norm)

    if not added_files:
        raise RuntimeError("No files matched the source proposal allowlist")

    return archive_path


REQUIRED_SOURCE_ENTRIES = (
    "agent_mesh/posix_containment.py",
    "scripts/verify_mesh_install.py",
    "scripts/acceptance/gui_fixture_transition.py",
    "scripts/acceptance/gui_core_v3_fixture.py",
    "scripts/acceptance/probe_gui_core_v3.py",
    "agent_mesh/gui_server.py",
    "agent_mesh/gui_viewmodel.py",
    "agent_mesh/allowed_roots.py",
    "agent_mesh/gui/__init__.py",
    "agent_mesh/gui/git_trust.py",
    "agent_mesh/gui/sanitization.py",
    "agent_mesh/gui/sqlite_readers.py",
    "agent_mesh/acp/__init__.py",
    "agent_mesh/acp/sanitization.py",
    "agent_mesh/acp/update_parser.py",
    "agent_mesh/gui_assets/index.html",
    "agent_mesh/gui_assets/app.js",
    "agent_mesh/gui_assets/style.css",
    "agent_mesh/forum.py",
    "agent_mesh/forum_operator.py",
    "agent_mesh/forum_transport.py",
    "agent_mesh/forum_web.py",
    "agent_mesh/gui_assets/forum.html",
    "agent_mesh/gui_assets/forum.js",
    "agent_mesh/gui_assets/forum.css",
    "agent_mesh/forum_context.py",
    "agent_mesh/forum_export.py",
    "agent_mesh/forum_demo.py",
    "agent_mesh/platform_paths.py",
    "agent_mesh/windows_worker.py",
    "agent_mesh/gui_assets/demo_fixture.json",
    "tests/product/test_forum_context.py",
    "tests/product/test_forum_export_demo.py",
    "docs/agent_mesh/gui.md",
    "tests/product/test_gui_server.py",
    "tests/product/test_gui_viewmodel.py",
    "tests/product/gui_browser.spec.js",
    "tests/product/permission_cases.json",
    "scripts/acceptance/probe_mesh_gui.py",
    "scripts/acceptance/mesh_gui_browser_runner.cjs",
    "scripts/acceptance/gui_browser_tools/package.json",
    "scripts/acceptance/gui_browser_tools/package-lock.json",
)


def verify_source_distributions(sdist_path: Path, source_zip_path: Path) -> None:
    with zipfile.ZipFile(source_zip_path, "r") as zf:
        zip_names = {n.replace("\\", "/") for n in zf.namelist()}

    with tarfile.open(sdist_path, "r:gz") as tf:
        sdist_stripped: set[str] = set()
        for entry in tf.getmembers():
            if entry.isdir():
                continue
            if not entry.isfile():
                raise ValueError(f'Unexpected non-file archive member: {entry.name}')
            member = entry.name
            norm = member.replace("\\", "/")
            if "/" in norm:
                sdist_stripped.add(norm.split("/", 1)[1])

    for label, entry_set in (("source.zip", zip_names), ("sdist", sdist_stripped)):
        for req in (*REQUIRED_SOURCE_ENTRIES, *REQUIRED_WHEEL_MODULES, "LICENSE", "NOTICE", "docs/agent_mesh/commercial.md"):
            if req not in entry_set:
                raise ValueError(f"Required source entry '{req}' missing from {label}")
        for item in entry_set:
            if item.startswith("agent_mesh/") and not is_path_allowlisted(item):
                raise ValueError(f"Unexpected core file in {label}: {item}")
            low = item.lower()
            if (
                low.startswith("artifacts/")
                or "node_modules/" in low
                or low.endswith(".token")
                or low.endswith(".exe")
                or low.endswith(".dll")
            ):
                raise ValueError(f"Forbidden entry in {label}: {item}")


def generate_manifest(archive_paths: list[Path], manifest_path: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    lines: list[str] = []

    for path in sorted(archive_paths, key=lambda p: p.name):
        sha = compute_sha256(path)
        manifest[path.name] = sha
        lines.append(f"{sha}  {path.name}")

    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def build_mesh_release(repo_root: Path, out_dir: Path, no_isolation: bool = True) -> dict[str, Any]:
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Building release artifacts from {repo_root} -> {out_dir}...")
    wheel_path, sdist_path = build_wheel_and_sdist(repo_root, out_dir, no_isolation=no_isolation)
    print(f"  [OK] Built wheel: {wheel_path.name}")
    print(f"  [OK] Built sdist: {sdist_path.name}")

    wheel_files = verify_wheel_contents(wheel_path)
    print(f"  [OK] Verified wheel contents: {len(wheel_files)} entries (clean agent_mesh package)")

    source_archive = out_dir / f"router-agent-mesh-{MESH_VERSION}-source.zip"
    create_source_archive(repo_root, source_archive)
    print(f"  [OK] Created source proposal archive: {source_archive.name}")

    verify_source_distributions(sdist_path, source_archive)
    print("  [OK] Verified sdist and source.zip inventories (assets, docs, specs, runner, lock)")

    manifest_path = out_dir / "SHA256SUMS.txt"
    manifest = generate_manifest([wheel_path, sdist_path, source_archive], manifest_path)
    for package in (wheel_path, sdist_path, source_archive):
        if compute_sha256(package) != manifest[package.name]:
            raise ValueError(f"Checksum verification failed: {package.name}")
    print(f"  [OK] Generated checksum manifest: {manifest_path.name}")
    for name, sha in manifest.items():
        print(f"       {sha}  {name}")

    return {
        "wheel": wheel_path,
        "sdist": sdist_path,
        "source_archive": source_archive,
        "manifest": manifest,
        "wheel_entries": wheel_files,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and verify Router Agent Mesh release packages.")
    parser.add_argument("--repo-root", default=".", help="Repository root (default: current directory)")
    parser.add_argument("--output-dir", default="dist/source-proposal", help="Output directory for archives")
    parser.add_argument("--no-isolation", action="store_true", default=True, help="Pass --no-isolation to build")
    parser.add_argument("--isolation", action="store_false", dest="no_isolation", help="Use build isolation")

    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    out_dir = Path(args.output_dir).resolve()

    try:
        build_mesh_release(repo_root, out_dir, no_isolation=args.no_isolation)
        print("\nRelease build and verification completed successfully.")
        return 0
    except Exception as exc:
        print(f"\nBuild verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
