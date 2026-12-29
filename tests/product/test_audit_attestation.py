import asyncio

import pytest

from agent_mesh.verification import verify_tests


@pytest.mark.parametrize("verifier,expected", [
    (None, "INCOMPLETE"), (lambda *a, **k: None, "INCOMPLETE"),
    (lambda *a, **k: ["invalid"], "INCOMPLETE"), (lambda *a, **k: [], "PASS"),
])
def test_attestation_requires_explicit_verifier(tmp_path, verifier, expected):
    async def observe(root):
        return "a" * 64

    async def dispatch(tool, arguments):
        return {"summary": {"passed": 1, "failed": 0, "errors": 0},
                "status": "success", "passed": True, "exit_code": 0, "junit_sha256": "b" * 64,
                "receipt": {"receipt_id": "sample", "inputs": {"workspace": "c" * 64}}}

    out = asyncio.run(verify_tests(workspace=tmp_path, path=".", dispatch=dispatch, observe_tree=observe,
                                  lease_held=True, require_attestation=True, verify_receipt_fn=verifier))
    assert out["disposition"] == expected
