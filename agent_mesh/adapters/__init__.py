"""Capability adapters and worktree evidence verification for Router MCP."""

from .worktree_verifier import (
    WorktreeEvidenceVerifier,
    WorktreeVerificationDecision,
    compute_worktree_candidate_hash,
    seal_receipt_with_worktree_verification,
)

__all__ = [
    "WorktreeEvidenceVerifier",
    "WorktreeVerificationDecision",
    "compute_worktree_candidate_hash",
    "seal_receipt_with_worktree_verification",
]
