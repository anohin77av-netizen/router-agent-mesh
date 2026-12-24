"""Product packaging verification tests.

Verifies:
- PKG01: Wheel builds from explicit package selection (only agent_mesh).
- PKG02: Wheel contents exclude router_shared, CAD, GPU, credentials, artifacts.
- PKG03: CLI help, entrypoints, and basic command execution.
- PKG05: Allowlisted source archive manifest validation and SHA-256 integrity.
- PKG06: Authoritative Apache-2.0 license, notices, docs, and CI definitions.
"""

from pathlib import Path
import sys
import zipfile
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.build_mesh_release import (  # noqa: E402
    FORBIDDEN_WHEEL_SUBSTRINGS,
    REQUIRED_WHEEL_MODULES,
    build_wheel_and_sdist,
    compute_sha256,
    create_source_archive,
    generate_manifest,
    is_path_allowlisted,
    verify_wheel_contents,
)
import agent_mesh  # noqa: E402
import agent_mesh.cli as cli  # noqa: E402


def test_pkg01_wheel_build(tmp_path: Path):
    """PKG01: wheel build with package selection."""
    wheel_path, sdist_path = build_wheel_and_sdist(PROJECT_ROOT, tmp_path, no_isolation=True)

    assert wheel_path.exists(), f"Wheel file was not created: {wheel_path}"
    assert wheel_path.name == f"router_agent_mesh-{agent_mesh.__version__}-py3-none-any.whl"
    assert wheel_path.stat().st_size > 1024, "Wheel size is suspiciously small"

    assert sdist_path.exists(), f"Sdist was not created: {sdist_path}"
    assert sdist_path.name.startswith(f"router_agent_mesh-{agent_mesh.__version__}")


def test_pkg02_wheel_archive_inspection(tmp_path: Path):
    """PKG02: wheel archive inspection (asserts no router_shared, CAD, GPU files)."""
    wheel_path, _ = build_wheel_and_sdist(PROJECT_ROOT, tmp_path, no_isolation=True)
    wheel_entries = verify_wheel_contents(wheel_path)
    assert len(wheel_entries) > 0

    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()

    # Asserts that all files are inside agent_mesh or dist-info
    for name in names:
        norm = name.replace("\\", "/")
        assert norm.startswith("agent_mesh/") or norm.startswith(
            f"router_agent_mesh-{agent_mesh.__version__}.dist-info/"
        ), (
            f"Disallowed entry in wheel: {name}"
        )

        norm_lower = norm.lower()
        for forbidden in FORBIDDEN_WHEEL_SUBSTRINGS:
            assert forbidden not in norm_lower, f"Forbidden keyword '{forbidden}' found in wheel entry: {name}"

    # Asserts that canonical agent_mesh modules are present
    norm_set = {n.replace("\\", "/") for n in names}
    for req in REQUIRED_WHEEL_MODULES:
        assert req in norm_set, f"Required module '{req}' missing from wheel"

    # Asserts that license files are packaged
    license_files = [n for n in norm_set if "LICENSE" in n or "NOTICE" in n]
    assert len(license_files) >= 2, f"License/NOTICE files not packaged in dist-info: {license_files}"


@pytest.mark.windows_only
def test_pkg03_cli_help_and_entrypoints(tmp_path: Path, monkeypatch, capsys):
    """PKG03: CLI help and entrypoints inspection."""
    # 1. Entrypoints in pyproject / wheel metadata
    wheel_path, _ = build_wheel_and_sdist(PROJECT_ROOT, tmp_path, no_isolation=True)
    with zipfile.ZipFile(wheel_path, "r") as zf:
        ep_entry = [n for n in zf.namelist() if n.endswith("entry_points.txt")][0]
        ep_text = zf.read(ep_entry).decode("utf-8")

    assert "agent-mesh = agent_mesh.cli:main" in ep_text
    assert "agent-mesh-mcp = agent_mesh.router_bus_mcp:main" in ep_text
    assert "agent-mesh-acp = agent_mesh.acp_a2a_bridge:main" in ep_text

    # 2. CLI Help output
    ret = cli.main(["--help"])
    assert ret == 0
    captured = capsys.readouterr()
    for subcmd in ("init", "doctor", "serve", "status", "cancel", "reconcile", "exec"):
        assert subcmd in captured.out

    # 3. CLI Doctor execution (must be clean, truthful, no model requests)
    ret_doc = cli.main(["doctor", "--workspace", str(tmp_path)])
    assert ret_doc in (0, 1)
    cap_doc = capsys.readouterr()
    assert "Router Agent Mesh Environment Doctor" in cap_doc.out
    assert "Python version:" in cap_doc.out
    assert "Windows OS Job containment:" in cap_doc.out
    assert "Git CLI:" in cap_doc.out
    assert "Qwen CLI:" in cap_doc.out

    # 4. CLI Init execution
    ws = tmp_path / "ws"
    st = tmp_path / "st"
    ret_init = cli.main(["init", "--workspace", str(ws), "--state-dir", str(st)])
    assert ret_init == 0
    cap_init = capsys.readouterr()
    assert "Router Agent Mesh initialized successfully" in cap_init.out
    assert (st / "gateway_tokens.json").exists()
    assert (st / "credentials" / "operator.token").exists()
    assert (st / "credentials" / "worker.token").exists()
    assert (st / "credentials" / "observer.token").exists()

    # Ensure token values are not printed
    tok = (st / "credentials" / "operator.token").read_text(encoding="utf-8").strip()
    assert tok not in cap_init.out, "Operator token value leaked in init output!"

    # 5. CLI Status on newly initialized store
    ret_status = cli.main(["status", "--state-dir", str(st)])
    assert ret_status == 0
    cap_status = capsys.readouterr()
    assert "No tasks found" in cap_status.out


def test_pkg05_source_archive_manifest_validation(tmp_path: Path):
    """PKG05: source archive manifest validation."""
    archive_path = tmp_path / f"router-agent-mesh-{agent_mesh.__version__}-source.zip"
    create_source_archive(PROJECT_ROOT, archive_path)

    assert archive_path.exists()
    assert archive_path.stat().st_size > 1024

    with zipfile.ZipFile(archive_path, "r") as zf:
        names = zf.namelist()

    norm_names = [n.replace("\\", "/") for n in names]

    # Verify no denylisted entries
    for name in norm_names:
        assert not name.endswith(".pyc"), f"Compiled bytecode in source archive: {name}"
        assert "__pycache__" not in name, f"pycache in source archive: {name}"
        assert not name.endswith(".token"), f"Token file in source archive: {name}"
        assert not name.startswith(".git/"), f"Git internal in source archive: {name}"
        assert not name.startswith(".worktrees/"), f"Worktree in source archive: {name}"
        assert not name.startswith("artifacts/"), f"Artifact in source archive: {name}"
        assert not name.startswith("router_shared/"), f"router_shared in source archive: {name}"
        assert not name.startswith("tool_broker/"), f"tool_broker in source archive: {name}"

    # Verify essential files present
    essential = (
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "NOTICE",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "agent_mesh/cli.py",
        "scripts/build_mesh_release.py",
        "tests/product/test_packaging.py",
    )
    for req in essential:
        assert req in norm_names, f"Essential file '{req}' missing from source archive"

    # Verify SHA-256 manifest generation
    manifest_path = tmp_path / "SHA256SUMS.txt"
    manifest = generate_manifest([archive_path], manifest_path)

    calculated_hash = compute_sha256(archive_path)
    assert manifest[archive_path.name] == calculated_hash
    manifest_lines = manifest_path.read_text(encoding="utf-8").strip().splitlines()
    assert any(line.startswith(calculated_hash) for line in manifest_lines)


def test_pkg06_license_and_doc_files_present_and_valid():
    """PKG06: license and doc files present and valid Apache-2.0."""
    # 1. Authoritative Apache-2.0 LICENSE
    license_file = PROJECT_ROOT / "LICENSE"
    assert license_file.exists(), "LICENSE file missing"
    license_text = license_file.read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    assert "http://www.apache.org/licenses/" in license_text

    # 2. NOTICE file
    notice_file = PROJECT_ROOT / "NOTICE"
    assert notice_file.exists(), "NOTICE file missing"
    notice_text = notice_file.read_text(encoding="utf-8")
    assert "Router Agent Mesh" in notice_text
    assert "Copyright 2026 Router Agent Mesh contributors" in notice_text
    assert "Apache License, Version 2.0" in notice_text

    # 3. Product Documentation
    assert (PROJECT_ROOT / "README.md").exists()
    assert (PROJECT_ROOT / "CHANGELOG.md").exists()
    assert (PROJECT_ROOT / "CONTRIBUTING.md").exists()
    assert (PROJECT_ROOT / "SECURITY.md").exists()

    docs_dir = PROJECT_ROOT / "docs" / "agent_mesh"
    assert docs_dir.is_dir()
    required_docs = [
        "architecture.md",
        "configuration.md",
        "threats_and_limits.md",
        "recovery.md",
        "providers.md",
        "protocol.md",
        "quickstart.md",
        "release-checklist.md",
    ]
    for doc in required_docs:
        doc_path = docs_dir / doc
        assert doc_path.exists(), f"Required doc missing: {doc}"
        assert doc_path.stat().st_size > 50, f"Doc '{doc}' is empty or too short"

    # 4. Examples
    examples_dir = PROJECT_ROOT / "examples" / "agent_mesh"
    assert examples_dir.is_dir()
    required_examples = [
        "config_example.json",
        "direct_execution.py",
        "gateway_rpc_example.py",
        "mcp_client_example.py",
    ]
    for ex in required_examples:
        ex_path = examples_dir / ex
        assert ex_path.exists(), f"Required example missing: {ex}"
        assert ex_path.stat().st_size > 20, f"Example '{ex}' is empty"

    # 5. CI Workflow
    workflow_file = PROJECT_ROOT / ".github" / "workflows" / "agent-mesh.yml"
    assert workflow_file.exists(), "CI workflow file missing"
    workflow_text = workflow_file.read_text(encoding="utf-8")
    assert "windows-latest" in workflow_text
    assert "3.11" in workflow_text
    assert "3.12" in workflow_text


def test_pkg07_cli_from_cyrillic_spaces_cwd(tmp_path: Path, capsys):
    """PKG07: Verifies agent-mesh CLI commands run cleanly from a foreign CWD with spaces and Cyrillic."""
    cyrillic_cwd = tmp_path / "Тест Проверка Шины 2026"
    cyrillic_cwd.mkdir(parents=True, exist_ok=True)

    # Run doctor in foreign CWD
    ret = cli.main(["doctor", "--workspace", str(cyrillic_cwd)])
    assert ret in (0, 1)
    captured = capsys.readouterr()
    assert "Router Agent Mesh Environment Doctor" in captured.out

    # Run acp doctor
    ret_acp = cli.main(["acp", "doctor", "--agent", "cursor", "--workspace", str(cyrillic_cwd)])
    assert ret_acp == 0
    cap_acp = capsys.readouterr()
    assert "ACP Doctor Inspection for 'cursor':" in cap_acp.out


def test_pkg08_storage_sql_and_allowlist_glob_depth():
    """PKG08: storage SQL DDL migrations are allowlisted and ** globs work across depths."""
    assert is_path_allowlisted("agent_mesh/storage/execution_ledger.sql")
    assert is_path_allowlisted("agent_mesh/storage/0002_authority_epochs.sql")
    assert is_path_allowlisted("docs/agent_mesh/nested/deep/guide.md")
    assert is_path_allowlisted("tests/product/fixtures/acp_peer.py")
    assert not is_path_allowlisted("agent_mesh/adapters/registry.py")
    assert not is_path_allowlisted("agent_mesh/registry/kompas_pipe_plugin.py")
