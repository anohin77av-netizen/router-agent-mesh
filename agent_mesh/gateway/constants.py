"""Shared constants for the MK4 gateway submodules."""

from __future__ import annotations


from pathlib import Path
import re
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[2]
_MESH_META_METHODS = frozenset({
    "mesh.catalog_index", "mesh.capability_schema", "mesh.exposed_tools", "mesh.invoke",
})
_MODULAR_CALL_METHODS = frozenset({"mesh.invoke", "mesh/invoke", "tools/call"})
_STAGE_CONTROL_METHODS = {
    alias: handler
    for action, handler in (
        ("slot", "stage_slot"), ("request", "request_stage_capability"),
        ("assign", "assign_stage_kit"), ("get", "get_stage_kit"),
        ("history", "stage_kit_history"), ("advise", "advise_stage_budget"),
    )
    for alias in (f"mesh.stage_kit.{action}", f"mesh/stage_kit/{action}")
}
_INVOCATION_METADATA_KEYS = frozenset({
    "stage_task_id", "board_task_id", "session_id",
    "allowed_modules", "authority_epoch", "correlation_id", "explicit_user_opt_in",
    "idempotency_key", "permit_id", "staging_id", "preview_token", "approval_token",
    "worktree_path", "workspace_id", "task_id", "antigravity.google/root_conversation_id",
    "root_conversation_id", "rootConversationId", "tool_call_id", "toolCallId",
})
_REPO_DSH_HEADLESS = (Path(__file__).resolve().parents[2] / "scripts" / "dsh_headless.py").resolve()
_DSH_HEADLESS_TEMPLATE: list[str] = (
    [sys.executable, str(_REPO_DSH_HEADLESS), "--json", "{prompt}"]
    if _REPO_DSH_HEADLESS.is_file()
    else [sys.executable, "-m", "agent_mesh.dsh_headless", "--json", "{prompt}"]
)
_ACP_SESSION_SKILL = "delegate_acp_session"
_PIPELINE_SKILL = "mesh_pipeline_run"
_ASYNC_CAPABLE_SKILLS = frozenset({_ACP_SESSION_SKILL, _PIPELINE_SKILL, "isolated_worktree_task"})
_PIPELINE_NAMES = frozenset({"cli_verify_bundle", "acp_feedback_review", "cross_review_repair"})
_ACP_PROFILES = frozenset({"codex_acp", "claude_acp", "grok_acp", "qwen_acp", "agy_acp"})
_ACP_VALID_OPERATIONS = frozenset({"start", "resume", "fork"})
_ACP_VALID_REASONING_EFFORTS = frozenset({"none", "low", "medium", "high", "xhigh", "max"})
_ACP_SUMMARY_MAX_BYTES = 1536
_ACP_MAX_FALLBACKS = 4
_ACP_SAFE_TASK_DIR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_ACP_WORKER_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ACP_BOARD_MCP_TOOLS: tuple[str, ...] = (
    "forum_read",
    "forum_write",
    "board_read",
    "board_summary",
    "board_post",
    "board_claim_task",
    "inbox_send",
    "inbox_lease",
    "inbox_ack",
)
_ACP_READ_MCP_TOOLS: tuple[str, ...] = (
    "code_slicer",
    "router_ast_search",
    "universal_code_search",
)
_WAIT_ANY_MAX_IDS = 64
_WAIT_ANY_TERMINAL_STATES = frozenset({
    "completed", "failed", "canceled", "cancel_unconfirmed", "error", "expired",
})
AGENT_ARGV_TEMPLATES: dict[str, list[str]] = {
    "grok": [
        "grok",
        "--output-format",
        "streaming-json",
        "--tools",
        "read_file,grep,list_dir",
        "--max-turns",
        "15",
        "--prompt-file",
        "{payload_file}",
        "--disable-web-search",
        "--no-subagents",
    ],
    "dsh": list(_DSH_HEADLESS_TEMPLATE),
    "cursor": ["cursor-agent", "-p", "--mode", "plan", "--output-format", "json", "--trust", "{prompt}"],
    "qwen": [
        "qwen",
        "--approval-mode",
        "plan",
        "--allowed-tools",
        "read_file",
        "grep",
        "glob",
        "list_directory",
        "--output-format",
        "json",
        "--max-subagent-depth",
        "1",
        "-p",
        "{prompt}",
    ],
    "claude": ["claude", "-p", "--output-format", "json", "--permission-mode", "plan", "{prompt}"],
    "agy": ["agy", "--mode", "plan", "--sandbox", "--output-format", "json", "-p", "{prompt}"],
    "codex": ["codex", "exec", "-s", "read-only", "--no-subagents", "--ephemeral", "--json", "--", "{prompt}"],
    "pytest": ["python", "-m", "pytest", "-q"],
    "ruff": ["python", "-m", "ruff", "check", "."],
}
