"""Regression tests for the 2026-12-25 bus & CLI audit fixes."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

from agent_mesh import agent_profiles as ap
from agent_mesh.acp_contract_guard import build_mk7_secret_scanner, evaluate_acp_permission
from agent_mesh.contracts.catalog_loader import load_capability_catalog
from agent_mesh.hooks.contract_discovery import get_exposed_tools_for_context
from agent_mesh.stage_kit_board import StageKitBoard, StageKitPolicy


# ---------------------------------------------------------------------------
# Fix 1: evaluate_acp_permission handles real Windows pwsh worktree commands
# ---------------------------------------------------------------------------
def _perm(tmp_path: Path, command: str, *, scope: tuple[str, ...] = ("*",)):
    raw = {"command": command, "cwd": str(tmp_path)}
    tool = {"title": command, "kind": "execute", "rawInput": raw, "locations": []}
    return evaluate_acp_permission(
        {"toolCall": tool},
        workspace=tmp_path,
        allowed_change_scope=scope,
    )


def test_dec24_r32_pwsh_pytest_allowed(tmp_path: Path):
    cmd = (
        '"C:\\Program Files (x86)\\PowerShell\\7\\pwsh.exe" -Command '
        '\'$env:TMP=$env:TEMP=(New-Item -ItemType Directory -Path "out/scratch/r32-$([guid]::NewGuid())" -Force).FullName\n'
        'python -m pytest -q tests/test_bus_hardening_r32_v6.py tool_broker/tests.py\''
    )
    assert _perm(tmp_path, cmd).action == "allow_once"


def test_dec24_w3b_m3_cleanup_and_inspect_allowed(tmp_path: Path):
    cmd = (
        '"C:\\Program Files (x86)\\PowerShell\\7\\pwsh.exe" -Command '
        '\'$f=@(\'\\\'\'core/src/kompas_core/signatures/engine.py\'\\\'\',\'\\\'\'apps/pdf_master/pdf_master_pro_v11_9.py\'\\\'\'); '
        '$env:PYTHONPATH=\'\\\'\'core/src;apps/pdf_master\'\\\'\'; '
        '$root=(Get-Location).Path\n'
        'foreach ($name in @(\'\\\'\'.pytest-m3-1658b576-15eb-4b1b-808f-1e46913af13e\'\\\'\')){\n'
        ' $dir=Get-Item -LiteralPath $name\n'
        ' if ($dir.Parent.FullName -eq $root -and !$dir.LinkType) {Remove-Item -LiteralPath $dir.FullName -Recurse -Force}\n'
        '}\n'
        'git status -sb; git diff --check; rg \'\\\'\'def __init__|def close|def save\'\\\'\' $f[1] | Select-Object -First 12; '
        'rg \'\\\'\'except .*:\'\\\'\' $f[0] -A1 | Select-String \'\\\'\'pass\'\\\'\'\''
    )
    assert _perm(tmp_path, cmd).action == "allow_once"


@pytest.mark.parametrize(
    "cmd",
    [
        "Remove-Item -Recurse .",
        "Remove-Item -Recurse core",
        '"pwsh.exe" -Command \'Remove-Item -LiteralPath core -Recurse -Force\'',
        '"pwsh.exe" -Command \'foreach ($n in @(\'\\\'\'src\'\\\'\')) { Remove-Item -LiteralPath $n -Recurse -Force }\'',
        "git push origin main",
        "git reset --hard HEAD~1",
        "codex exec -s read-only hi",
        "Get-Content .env",
        "Get-Content tokens.json",
    ],
)
def test_dangerous_commands_still_rejected(tmp_path: Path, cmd: str):
    assert _perm(tmp_path, cmd).action == "reject_once"


# ---------------------------------------------------------------------------
# Fix 2: MK7 secret scanner avoids false positives on code/prose
# ---------------------------------------------------------------------------
def test_mk7_secret_scanner_allows_technical_code_blocks_real_secrets():
    router_root = Path(__file__).resolve().parents[3] / "router_v6"
    scanner = build_mk7_secret_scanner(router_root if router_root.is_dir() else None)

    for benign in (
        "secret_scanner = build_mk7_secret_scanner()",
        "token_registry: ScopedTokenRegistry",
        "def check(api_key: Optional[str] = None):",
        "token_file = Path(arg)",
        "Built on CancellationToken:\n  - Keeps job history cleanly",
    ):
        assert scanner(benign) is False, f"false positive on: {benign!r}"

    for secret in (
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdefghij.klmnopqrst",
        "sk-proj-1234567890abcdefghijklmnop",
        'api_key="my_real_secret_12345"',
        "password=hunter2secret99",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
    ):
        assert scanner(secret) is True, f"missed real secret: {secret!r}"


# ---------------------------------------------------------------------------
# Fix 3: agent_mesh.dsh_headless is importable & runnable
# ---------------------------------------------------------------------------
def test_dsh_headless_module_help():
    res = subprocess.run(
        [sys.executable, "-m", "agent_mesh.dsh_headless", "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0
    assert "dsh_headless" in res.stdout


# ---------------------------------------------------------------------------
# Fix 4: Windows .cmd/.ps1 CLI resolution
# ---------------------------------------------------------------------------
def test_resolve_cursor_prefers_cmd_over_ps1(tmp_path: Path):
    ps1 = tmp_path / "cursor-agent.ps1"
    cmd = tmp_path / "cursor-agent.cmd"
    ps1.write_text("# shim\n", encoding="utf-8")
    cmd.write_text("@echo off\n", encoding="utf-8")
    exe, argv = ap.resolve_cursor_cli_command(str(ps1))
    assert exe == str(cmd)
    assert argv == [str(cmd)]


def test_resolve_cursor_wraps_ps1_when_no_cmd(tmp_path: Path):
    ps1 = tmp_path / "cursor-agent.ps1"
    ps1.write_text("# shim\n", encoding="utf-8")
    exe, argv = ap.resolve_cursor_cli_command(str(ps1))
    assert "powershell" in exe.lower()
    assert "-ExecutionPolicy" in argv
    assert "Bypass" in argv
    assert str(ps1) in argv


# ---------------------------------------------------------------------------
# Fix 5: Exposed MCP wire tool names must match [A-Za-z0-9_-]+
# ---------------------------------------------------------------------------
def test_exposed_tools_have_valid_mcp_names():
    cat_path = Path(__file__).resolve().parents[3] / "router_v6" / "config" / "wp3_capability_catalog.json"
    if not cat_path.is_file():
        pytest.skip("router_v6 catalog not present alongside repo")
    catalog = load_capability_catalog(cat_path)
    tools = get_exposed_tools_for_context(
        catalog=catalog,
        principal_role="operator",
        hop_depth=0,
        include_meta_tools=True,
        modular_adapters_enabled=True,
    )
    assert tools
    for tool in tools:
        assert re.fullmatch(r"[A-Za-z0-9_-]+", tool["name"]), f"invalid MCP tool name: {tool['name']!r}"
        if tool.get("canonical_id") == "cad.kompas.script_architect_live":
            assert tool["name"] == "kompas_script_architect_plane_b"


# ---------------------------------------------------------------------------
# Fix 7: StageKitPolicy.is_exempt matches ACP worker identities
# ---------------------------------------------------------------------------
def test_stage_kit_is_exempt_matches_acp_worker_ids(tmp_path: Path):
    board = StageKitBoard(tmp_path / "stage.sqlite3")
    policy = StageKitPolicy(
        board,
        kits={"base": ["code_slicer"]},
        governed_modules=["code_edit"],
        exempt_agents=("codex", "grok", "dsh"),
    )
    assert policy.is_exempt("codex") is True
    assert policy.is_exempt("codex_acp") is True
    assert not policy.is_exempt("acp-codex_acp-task123")
    assert not policy.is_exempt("acp-grok-review1")
    policy.bind_worker_profile("acp-codex_acp-task123", "codex_acp")
    policy.bind_worker_profile("acp-grok-review1", "grok_acp")
    assert policy.is_exempt("acp-codex_acp-task123") is True
    assert policy.is_exempt("acp-grok-review1") is True
    assert policy.is_exempt("grok_acp") is True
    assert policy.is_exempt("dsh") is True
    assert policy.is_exempt("unknown_agent") is False
    assert policy.is_exempt("acp-unknown_acp-task1") is False
