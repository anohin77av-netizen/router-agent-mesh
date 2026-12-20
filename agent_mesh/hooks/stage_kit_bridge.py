"""StageKitBridgeMixin for the gateway contract hook."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any
from agent_mesh.hooks.contract_models import ContractHookRejection as ContractHookRejection
from ..stage_kit_board import StageBudgetAdvisor, StageKitTransitionError, StageKitPolicy


class StageKitBridgeMixin:
    @staticmethod
    def _require_stage_operator(principal_role: str, hop_depth: int) -> None:
        if principal_role not in {"operator", "orchestrator"} or int(hop_depth or 0) != 0:
            raise ContractHookRejection(-32002, "STAGE_KIT_OPERATOR_ONLY", "Root operator required")

    def stage_authority_epoch(self) -> int:
        """Stage assignments are local to the gateway's configured workspace."""
        snap = self.policy_snapshot()
        if snap.v7_client is None:
            if os.getenv("ROUTER_V7_ARCHIVED", "").strip().lower() in {"1", "true", "yes"}:
                return 1
            return 0 if snap.mode.value == "enforce" else 1
        try:
            epoch = snap.v7_client.get_current_epoch(self.default_workspace_id, timeout_s=0.5)
            return epoch if type(epoch) is int and epoch >= 1 else 0
        except Exception:
            return 0  # No positive assignment can match an unavailable authority.

    def _stage_policy(self) -> Any:
        if self.stage_kit_policy is None:
            raise ContractHookRejection(-32002, "STAGE_KIT_DISABLED", "Stage policy is disabled")
        return self.stage_kit_policy

    def stage_slot(self, *, principal_role, hop_depth, agent_id):
        self._require_stage_operator(principal_role, hop_depth)
        policy = self._stage_policy()
        return dict(rev=policy.board.revision(agent_id), epoch=self.stage_authority_epoch(),
                    current=self.get_stage_kit(agent_id=agent_id, principal_role=principal_role, hop_depth=hop_depth))

    def request_stage_capability(self, *, agent_id, principal_role, hop_depth, **params):
        try:
            return self._stage_policy().request_capability(agent_id, actor=agent_id, **params)
        except StageKitTransitionError as exc:
            raise ContractHookRejection(-32002, exc.code, exc.message) from exc

    def assign_stage_kit(
        self, *, principal_role: str, hop_depth: int = 0, agent_id: str, task_id: str,
        kit: str, session_id: str = "", authority_epoch: int = 1, ttl_s: float | None = None,
        expected_rev: int | None = None, previous_result: str = "",
        artifact_ref: str | None = None, verify_artifact_exists: bool = False, actor: str = "",
    ) -> dict[str, Any]:
        self._require_stage_operator(principal_role, hop_depth)
        with self._lock:
            try:
                policy = self._stage_policy()
                if kit != "off" and authority_epoch != self.stage_authority_epoch():
                    raise ContractHookRejection(-32002, "STAGE_EPOCH_MISMATCH", "Check authority epoch")
                return policy.assign(
                    agent_id, task_id, kit, session_id=session_id, authority_epoch=authority_epoch,
                    ttl_s=ttl_s, expected_rev=expected_rev, previous_result=previous_result,
                    artifact_ref=artifact_ref, verify_artifact_exists=verify_artifact_exists,
                    actor=actor, in_flight_check=lambda aid, _sid: self.has_active_calls(aid),
                )
            except StageKitTransitionError as exc:
                raise ContractHookRejection(-32002, exc.code, exc.message) from exc

    def get_stage_kit(
        self, *, agent_id: str, task_id: str | None = None, session_id: str | None = None,
        principal_role: str = "anonymous", hop_depth: int = 0,
    ) -> dict[str, Any] | None:
        self._require_stage_operator(principal_role, hop_depth)
        policy = self._stage_policy()
        current = policy.board.current(agent_id, task_id=task_id, session_id=session_id)
        if current is None:
            return None
        result = asdict(current)
        if isinstance(policy, StageKitPolicy):
            result["reassign_required"] = current.kit != "off" and (
                current.authority_epoch != self.stage_authority_epoch()
                or not policy.matches_digest(current)
            )
        return result

    def stage_kit_history(
        self, *, task_id: str | None = None, agent_id: str | None = None,
        since_event_id: int = 0, limit: int = 50,
        principal_role: str = "anonymous", hop_depth: int = 0,
    ) -> dict[str, Any]:
        self._require_stage_operator(principal_role, hop_depth)
        return self._stage_policy().board.history(
            task_id=task_id, agent_id=agent_id, since_event_id=since_event_id, limit=limit,
        )

    @staticmethod
    def advise_stage_budget(
        *, principal_role: str | None = None, hop_depth: int = 0, **budget: Any,
    ) -> dict[str, Any]:
        if principal_role is not None:
            StageKitBridgeMixin._require_stage_operator(principal_role, hop_depth)
        return StageBudgetAdvisor.advise(**budget)

    def has_active_calls(self, agent_id: str, session_id: str | None = None) -> bool:
        with self._lock:
            if session_id:
                return self._active_stage_calls.get((agent_id, session_id), 0) > 0
            return any(aid == agent_id and count > 0
                       for (aid, _), count in self._active_stage_calls.items())

    @staticmethod
    def stage_key_for_call(
        metadata: Mapping[str, Any], caller: str, root_conversation_id: str,
    ) -> tuple[str, str]:
        return (
            str(caller or "").strip(),
            str(root_conversation_id or metadata.get("session_id") or "").strip(),
        )

    def _release_stage_call(self, ledger_task_id: str) -> None:
        with self._lock:
            key = self._attempt_stage_keys.pop(ledger_task_id, None)
            if key is not None:
                self._active_stage_calls[key] -= 1
                if not self._active_stage_calls[key]:
                    del self._active_stage_calls[key]
