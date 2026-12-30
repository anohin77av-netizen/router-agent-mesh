"""Workspace validation and argv/CLI/worktree skill execution"""

from __future__ import annotations


import asyncio
from functools import partial
from pathlib import Path
import secrets
import shutil
import time
from typing import Any

from agent_mesh.events import EventProvenance
from agent_mesh.verification import WorktreeLease, WorktreeLeaseBusyError, relative_test_path, verify_tests
from agent_mesh.qwen_serve_supervisor import (
    QwenTransportError,
)
from agent_mesh.qwen_shell_transport import (
    MAX_COMMAND_LENGTH,
    estimate_wrapped_length,
)
from agent_mesh.gateway.constants import (
    _ACP_PROFILES,
    AGENT_ARGV_TEMPLATES,
)
from agent_mesh.gateway.cli_options import (
    _gateway_agy_settings_args,
    _gateway_agy_stream_input,
    _extract_headless_cli_output,
)


class SkillsExecutionMixin:
    """Mixin for MK4A2AGateway: Workspace validation and argv/CLI/worktree skill execution."""


    def _allowed_workspace_roots(self, *, explicit_env_only: bool = False) -> tuple[Path, ...]:
        from agent_mesh.allowed_roots import resolve_extra_allowed_roots

        primary = Path(self.repo_root).resolve()
        return (primary, *resolve_extra_allowed_roots(
            primary, explicit_env_only=explicit_env_only, state_dir=self.state_dir,
        ))

    def _validate_cwd(self, raw_cwd: str | None, *, explicit_env_only: bool = False) -> Path:
        target = Path(raw_cwd).resolve() if raw_cwd else self.repo_root
        if not target.exists() or not target.is_dir():
            raise QwenTransportError(f"Target cwd does not exist: {target}")
        if not any(target.is_relative_to(root) for root in self._allowed_workspace_roots(explicit_env_only=explicit_env_only)):
            raise QwenTransportError(
                f"Security policy violation: cwd {target} must be inside {self.repo_root}"
            )
        return target

    def execute_argv_skill(
        self, payload: dict[str, Any], *, execution_claimed: bool = False,
    ) -> dict[str, Any]:
        from agent_mesh.launch_policy import check_launch
        check_launch()
        if not self.allow_custom_argv:
            raise QwenTransportError("custom argv is disabled by policy")
        argv = payload.get("argv")
        if not isinstance(argv, list) or not argv:
            raise QwenTransportError("exec_argv requires non-empty 'argv' list")
        work_dir = self._validate_cwd(payload.get("cwd"), explicit_env_only=True)
        deadline_s = self._check_budget(float(payload.get("deadline_s", 120.0)))
        t0 = time.monotonic()
        res = self._invoke(
            str(payload.get("_task_id") or ""), list(argv), work_dir, deadline_s,
            execution_claimed=execution_claimed,
        )
        return res.to_a2a_dict(cwd=work_dir, elapsed_s=time.monotonic() - t0)

    def delegate_cli_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        from agent_mesh.launch_policy import check_launch
        check_launch()
        agent = str(payload.get("agent") or "qwen").lower()
        if agent not in AGENT_ARGV_TEMPLATES:
            raise QwenTransportError(f"Unsupported agent profile: {agent!r}")
        prompt = str(payload.get("prompt") or "")
        if not prompt.strip():
            raise QwenTransportError("delegate_cli_agent requires non-empty 'prompt'")
        work_dir = self._validate_cwd(payload.get("cwd"))
        deadline_s = self._check_budget(float(payload.get("deadline_s", 300.0)))

        if payload.get("read_only") is False:
            raise QwenTransportError("delegate_cli_agent enforces read_only=True")
        template = list(AGENT_ARGV_TEMPLATES[agent])
        stdin_bytes: bytes | None = None
        settings_args: list[str] = []
        if agent == "grok":
            if "--tools" not in template:
                template = [template[0], "--tools", "read_file,grep,list_dir", "--max-turns", "5", *template[1:]]
        if agent == "agy":
            raw_settings = payload.get("settings") if payload.get("settings") is not None else payload.get("agy_settings")
            if raw_settings is not None:
                settings_args = _gateway_agy_settings_args(raw_settings, read_only=True)
            raw_fmt = payload.get("input_format")
            use_stream = bool(payload.get("stream_json_input"))
            if raw_fmt is not None:
                norm_fmt = str(raw_fmt).strip().lower()
                if norm_fmt not in {"text", "stream-json"}:
                    raise QwenTransportError(f"Unsupported agy input_format: {raw_fmt!r}")
                if norm_fmt == "stream-json":
                    use_stream = True
            if use_stream:
                template = [part for part in template if part not in {"{prompt}", "-p"}]
                if "--output-format" in template:
                    out_idx = template.index("--output-format") + 1
                    if out_idx < len(template):
                        template[out_idx] = "stream-json"
                else:
                    template += ["--output-format", "stream-json"]
                if "--input-format" not in template:
                    template += ["--input-format", "stream-json"]
                stdin_bytes = _gateway_agy_stream_input(prompt)

        from agent_mesh.agent_profiles import (
            avoid_batch_shim,
            resolve_agy_executable,
            resolve_claude_cli_command,
            resolve_codex_cli_command,
            resolve_cursor_cli_command,
            resolve_qwen_cli_command,
        )
        head = template[0]
        if agent == "codex" or head == "codex":
            _, prefix = resolve_codex_cli_command()
            template = [*prefix, *template[1:]]
        elif agent == "claude" or head == "claude":
            _, prefix = resolve_claude_cli_command()
            template = [*prefix, *template[1:]]
        elif agent == "agy" or head == "agy":
            template = [resolve_agy_executable(), *template[1:]]
        elif agent == "cursor" or head == "cursor-agent":
            _, prefix = resolve_cursor_cli_command()
            template = [*prefix, *template[1:]]
        elif agent == "qwen" or head == "qwen":
            _, prefix = resolve_qwen_cli_command()
            template = [*prefix, *template[1:]]
        else:
            resolved = shutil.which(f"{head}.cmd") or shutil.which(head)
            if resolved:
                rp = Path(resolved)
                if rp.suffix.lower() == ".ps1":
                    cmd_sib = rp.with_suffix(".cmd")
                    if cmd_sib.is_file():
                        template = [str(cmd_sib), *template[1:]]
                    else:
                        ps = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
                        template = [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(rp), *template[1:]]
                else:
                    template[0] = resolved

        prompt_path: Path | None = None
        try:
            if any("{payload_file}" in part for part in template):
                prompt_path = work_dir / f".bus_prompt_{secrets.token_hex(4)}.txt"
                prompt_path.write_text(prompt, encoding="utf-8")
            argv: list[str] = []
            for part in template:
                val = part
                if prompt_path is not None:
                    val = val.replace("{payload_file}", str(prompt_path))
                val = val.replace("{prompt}", prompt)
                argv.append(val)
            if settings_args:
                if "-p" in argv:
                    idx_p = argv.index("-p")
                    argv = argv[:idx_p] + settings_args + argv[idx_p:]
                else:
                    argv = argv + settings_args
            try:
                argv = avoid_batch_shim(argv)
            except ValueError as exc:
                raise QwenTransportError(str(exc)) from exc
            wrapped_len = estimate_wrapped_length(argv)
            if wrapped_len > MAX_COMMAND_LENGTH:
                raise QwenTransportError(
                    f"Wrapped command length {wrapped_len} exceeds MAX_COMMAND_LENGTH={MAX_COMMAND_LENGTH} for agent {agent!r}"
                )
            t0 = time.monotonic()
            raw_exec_claimed = bool(payload.get("_execution_claimed"))
            res = self._invoke(
                str(payload.get("_task_id") or ""),
                argv,
                work_dir,
                deadline_s,
                stdin_bytes=stdin_bytes,
                execution_claimed=raw_exec_claimed,
                profile_id=agent,
            )
            out = res.to_a2a_dict(cwd=work_dir, elapsed_s=time.monotonic() - t0)
            if isinstance(out.get("stdout"), str):
                if agent == "dsh" and out.get("exitCode") == 0:
                    from agent_mesh.handoff_adapter import extract_dsh_ndjson_result

                    dsh_res = extract_dsh_ndjson_result(out["stdout"])
                    if dsh_res is not None:
                        dsh_ok, dsh_parsed, dsh_err = dsh_res
                        if not dsh_ok:
                            out["exitCode"] = 1
                            out["error"] = dsh_err or "invalid DSH NDJSON output"
                            out["output"] = ""
                            out["text"] = ""
                            if isinstance(out.get("execution"), dict):
                                out["execution"] = {**out["execution"], "outcome": "failed"}
                        else:
                            reply = dsh_parsed.get("reply_text")
                            if isinstance(reply, str):
                                out["output"] = reply
                                out["text"] = reply
                            if "envelope" in dsh_parsed:
                                out["structured_output"] = dsh_parsed["envelope"]
                            sid = dsh_parsed.get("sessionId") or dsh_parsed.get("session_id")
                            if isinstance(sid, str) and sid:
                                out["session_id"] = sid
                elif agent in {"grok", "qwen", "claude", "codex"}:
                    extracted_text, extracted_meta = _extract_headless_cli_output(agent, out["stdout"])
                    if isinstance(extracted_text, str) and extracted_text.strip():
                        if out.get("exitCode") == 0:
                            out["output"] = extracted_text
                            out["text"] = extracted_text
                        else:
                            out["partial_streaming_output"] = extracted_text
                    if isinstance(extracted_meta, dict):
                        for k, v in extracted_meta.items():
                            out.setdefault(k, v)
            if payload.get("compact_output") or payload.get("max_inline_bytes") is not None:
                from agent_mesh.session_modes import DEFAULT_DELEGATE_INLINE_BYTES, compact_delegate_output

                raw_budget = payload.get("max_inline_bytes")
                budget = (
                    DEFAULT_DELEGATE_INLINE_BYTES
                    if raw_budget is None
                    else max(256, min(int(raw_budget), 16384))
                )
                objective = str(payload.get("compaction_objective") or "")
                for key in ("stdout", "output", "text"):
                    val = out.get(key)
                    if isinstance(val, str) and len(val.encode("utf-8")) > budget:
                        report = compact_delegate_output(val, max_bytes=budget, objective=objective)
                        out[key] = report["pruned_text"]
                        out["compaction"] = {k: v for k, v in report.items() if k != "pruned_text"}
            return out
        finally:
            if prompt_path is not None:
                prompt_path.unlink(missing_ok=True)

    def isolated_worktree_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        from agent_mesh.launch_policy import check_launch
        check_launch()
        agent = str(payload.get("agent") or "dsh").lower()
        prompt = str(payload.get("prompt") or "")
        verification = payload.get("verification")
        assigned_task_id = payload.get("_task_id")
        if verification is None:
            if not self.allow_custom_argv:
                raise QwenTransportError("custom argv is disabled by policy")
        else:
            if self.test_runner_dispatch is None or self.test_tree_observer is None:
                raise QwenTransportError("Router test verification backend is unavailable")
            if (
                payload.get("verify_argv") is not None
                or not isinstance(verification, dict)
                or verification.keys() - {"path", "filter"}
                or not isinstance(verification.get("path"), str)
                or not verification["path"].strip()
                or (verification.get("filter") is not None and not isinstance(verification["filter"], str))
            ):
                raise QwenTransportError("verification requires a test path and optional filter")
            if not relative_test_path(verification["path"]):
                raise QwenTransportError("verification path must be relative to the assigned worktree")
            if assigned_task_id and payload.get("task_id") not in (None, assigned_task_id):
                raise QwenTransportError("verification must use the task assigned by Mesh")
        wt = self.worktree_mgr.create_task_worktree(
            agent=agent,
            task_id=assigned_task_id if verification is not None else payload.get("task_id"),
        )
        exec_mode = str(payload.get("execution_mode") or "headless").strip().lower()
        if exec_mode not in {"headless", "acp"}:
            raise QwenTransportError(f"Unsupported execution_mode: {exec_mode!r}")
        acp_profile_map = {
            "codex": "codex_acp",
            "claude": "claude_acp",
            "grok": "grok_acp",
            "qwen": "qwen_acp",
            "agy": "agy_acp",
        }
        if exec_mode == "acp" or agent in _ACP_PROFILES or agent == "claude":
            prof_id = agent if agent in _ACP_PROFILES else acp_profile_map.get(agent)
            if not prof_id:
                raise QwenTransportError(f"ACP worktree execution unsupported for agent {agent!r}")
            acp_sub_id = f"{assigned_task_id or wt.path.name}-acp"
            agent_out = self.execute_acp_session_skill(
                {
                    "profile_id": prof_id,
                    "prompt": prompt,
                    "read_only": False,
                    "worktree_path": str(wt.path),
                    "deadline_s": payload.get("deadline_s", 300.0),
                    "_task_id": acp_sub_id,
                }
            )
        else:
            agent_out = self.delegate_cli_skill(
                {
                    "agent": agent,
                    "prompt": prompt,
                    "cwd": str(wt.path),
                    "deadline_s": payload.get("deadline_s", 300.0),
                    "_task_id": assigned_task_id,
                    "_execution_claimed": bool(payload.get("_execution_claimed")),
                }
            )
        if assigned_task_id and self._execution_canceled(assigned_task_id):
            verify_out = {"disposition": "INCOMPLETE", "reason": "task_canceled"}
            verification_passed = False
            diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
        elif verification is None:
            verify_out = self.execute_argv_skill(
                {
                    "argv": payload.get("verify_argv") or ["python", "-m", "pytest", "-q"],
                    "cwd": str(wt.path),
                    "deadline_s": payload.get("verify_deadline_s", 120.0),
                    "_task_id": assigned_task_id,
                },
                execution_claimed=bool(assigned_task_id),
            )
            verification_passed = verify_out["exitCode"] == 0
            diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
        else:
            task_id = payload.get("_task_id")
            verify_out = {"disposition": "INCOMPLETE", "reason": "agent_execution_failed"}
            if agent_out["exitCode"] != 0:
                diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
            else:
                req_id = f"{task_id or wt.path.name}:tests"
                dispatch = partial(self.test_runner_dispatch, request_id=req_id)
                base_state_dir = getattr(self, "state_dir", None)
                lease_dir = (base_state_dir / "leases") if isinstance(base_state_dir, Path) else None
                try:
                    with WorktreeLease(wt.path, lease_dir=lease_dir) as lease:
                        verify_out = asyncio.run(verify_tests(
                            workspace=wt.path,
                            path=verification["path"],
                            test_filter=verification.get("filter"),
                            dispatch=dispatch,
                            observe_tree=self.test_tree_observer,
                            require_attestation=bool(getattr(self, "test_backend_requires_attestation", False)),
                            verify_receipt_fn=getattr(self, "test_receipt_verifier", None),
                            expected_request_id=req_id,
                            lease_held=True,
                            lease_id=lease.lease_id,
                        ))
                        diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
                except WorktreeLeaseBusyError:
                    verify_out = {
                        "disposition": "INCOMPLETE",
                        "reason": "worktree_lease_busy",
                        "lease_exclusive": False,
                    }
                    diff_artifact = self.worktree_mgr.capture_diff_artifact(wt)
            if task_id:
                provenance = (
                    EventProvenance.INDEPENDENTLY_VERIFIED
                    if verify_out["disposition"] == "PASS"
                    and verify_out.get("attestation") == "router_signed_receipt"
                    else EventProvenance.CLIENT_EXECUTED
                )
                self.task_service.record_mesh_event(
                    task_id=task_id,
                    kind="test_verification",
                    producer="mesh",
                    provenance=provenance,
                    payload=verify_out,
                )
            verification_passed = verify_out["disposition"] == "PASS"
        exit_code = 0 if agent_out["exitCode"] == 0 and verification_passed else 1
        execution = (
            verify_out.get("execution") if "exitCode" in verify_out
            else agent_out.get("execution")
        )
        if execution and execution.get("outcome") in {"completed", "failed"}:
            execution = {
                **execution,
                "outcome": "completed" if exit_code == 0 else "failed",
            }
        return {
            "exitCode": exit_code,
            "execution": execution,
            "agent_result": agent_out,
            "verification_result": verify_out,
            "worktree": diff_artifact,
        }

