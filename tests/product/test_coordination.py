import json
import subprocess
from types import SimpleNamespace
import pytest
from agent_mesh.hooks.check_plan import bind_checks
from agent_mesh.hooks.contract_models import ContractHookRejection
from agent_mesh.adapters.worktree_verifier import WorktreeEvidenceVerifier, observe_worktree_candidate


@pytest.fixture
def tree(tmp_path):
    root = tmp_path.resolve()
    for name in ("test_a.py", "test_b.py"):
        (root / name).write_text("def test_demo(): pass")
    for args in (["init"], ["add", "."], ["commit", "-m", "fixture"]):
        subprocess.run(
            ["git", "-c", "user.name=Check", "-c", "user.email=t@example.invalid", *args],
            cwd=root,
            check=True,
            timeout=10,
        )
    return root


@pytest.mark.parametrize(
    "plan",
    [
        [],
        [{"path": "../other.py"}],
        [{"path": "tests"}],
        [{"path": "test_a.py", "rerun_failed": True}],
        [{"path": "test_a.py"}] * 2,
        [{"path": "test_a.py", "filter": " "}],
        [{"path": "test_a.py::"}],
    ],
)
def test_bad_plan(monkeypatch, tmp_path, plan):
    (tmp_path / "test_a.py").touch()
    monkeypatch.setenv("MESH_COMMIT_CHECKS", json.dumps({str(tmp_path.resolve()): plan}))
    with pytest.raises(ContractHookRejection):
        bind_checks(
            str(tmp_path), SimpleNamespace(verify_plan=lambda: None, supports_assigned_checks=lambda: True)
        )


@pytest.mark.parametrize(
    "case,verdict",
    [
        ("ok", "PASS"),
        ("stale", "STALE"),
        ("other", "INCOMPLETE"),
        ("red", "FAIL"),
        ("missing", "INCOMPLETE"),
        ("timeout", "INCOMPLETE"),
        ("no_run", "INCOMPLETE"),
    ],
)
def test_plan(tree, monkeypatch, case, verdict):
    head, digest = observe_worktree_candidate(tree)
    rows = [{"path": "test_a.py", "filter": "demo"}, {"path": "test_b.py"}]
    monkeypatch.setenv("MESH_COMMIT_CHECKS", json.dumps({str(tree): rows}))
    ran = []

    class Client:
        def run_assigned_check(self, args, *, metadata):
            return self.call_tool("code_test_runner", args, metadata=metadata, max_inline_bytes=None)

        def artifact_payload(self, r):
            return r

        def call_tool(self, name, args, *, metadata, max_inline_bytes):
            assert metadata["attempt_id"] == "att"
            identity = dict(workspace=str(tree), head=head)
            if args.get("target") == "git":
                return dict(status="success", result=identity)
            if name == "code_test_runner":
                ran.append({k: v for k, v in args.items() if k in ("path", "filter")})
                if len(ran) == 2 and case == "timeout":
                    raise TimeoutError
                if len(ran) == 2 and case == "stale":
                    (tree / "test_b.py").write_text("pass")
                return dict(
                    status="success",
                    passed=True,
                    exit_code=0,
                    junit_sha256="b" * 64,
                    execution=dict(
                        run_id="a" * 32,
                        complete_tree=True,
                        verification="not_run" if case == "no_run" else "passed",
                    ),
                )
            assert args["params"] == ran[-1]
            scope = args["params"]["path"] + "::" + args["params"].get("filter", "<none>")
            return dict(
                status="success",
                result=dict(
                    **identity,
                    cached=True,
                    run_attested=case != "missing",
                    run_workspace=str(tree),
                    run_head=head,
                    run_candidate_sha256=digest,
                    run_id=("d" if case == "other" else "a") * 32,
                    scope=scope,
                    passed=case != "red",
                    exit_code=0,
                    junit_sha256="b" * 64,
                    status="success",
                ),
            )

    verifier = WorktreeEvidenceVerifier(Client())
    checks = bind_checks(str(tree), verifier)
    monkeypatch.delenv("MESH_COMMIT_CHECKS")
    assert bind_checks(str(tree), verifier) == ()
    d = verifier.verify_plan(str(tree), checks, metadata={"attempt_id": "att"})
    assert d.verifier_verdict == verdict, d
    if verdict == "PASS":
        assert ran == rows and len(set(d.check_receipts)) == 2


def test_dynamic_commit_check_plan_registry_and_http_auth(tree, monkeypatch):
    import json as _json
    from agent_mesh.a2a_mk4_gateway import MK4A2AGateway
    from agent_mesh.bus_config import ScopedTokenRegistry
    from agent_mesh.hooks.check_plan import OperatorCheckPlanRegistry
    from agent_mesh.hooks.dispatch_lifecycle import _build_write_apply_outcome
    from agent_mesh.transport_result import QwenTransportResult

    reg = OperatorCheckPlanRegistry()
    verifier = SimpleNamespace(verify_plan=lambda *a, **kw: None, supports_assigned_checks=lambda: True)
    monkeypatch.setenv("MESH_COMMIT_CHECKS", _json.dumps({str(tree): [{"path": "test_b.py"}]}))
    # Env fallback works when no dynamic plan exists
    assert bind_checks(str(tree), verifier, dynamic_plans=reg) == (("test_b.py", None),)
    # Dynamic plan overrides env for that worktree
    reg.set_plan(str(tree), [{"path": "test_a.py", "filter": "demo"}])
    assert bind_checks(str(tree), verifier, dynamic_plans=reg) == (("test_a.py", "demo"),)
    assert reg.clear_plan(str(tree))[1] is True
    assert bind_checks(str(tree), verifier, dynamic_plans=reg) == (("test_b.py", None),)

    class _Sup:
        def execute(self, argv, **_kw):
            return QwenTransportResult(0, b"ok", b"", {"complete_tree": True, "cleanup_state": "verified", "outcome": "completed"})

    tokens = ScopedTokenRegistry(
        tokens_by_role={"operator": "op-tok-test-123456", "worker": "wk-tok-test-123456", "observer": "ob-tok-test-123456"},
        scopes_by_role={"operator": {"task:send", "governance:reload"}, "worker": {"task:read"}, "observer": {"task:read"}},
    )
    gw = MK4A2AGateway(_Sup(), repo_root=tree, state_dir=tree / ".state", token_registry=tokens)
    gw.contract_hook = SimpleNamespace(commit_check_plans=reg)
    body = _json.dumps({"worktree_path": str(tree), "checks": [{"path": "test_a.py"}]}).encode("utf-8")

    # Worker & observer must be rejected (403)
    for role_tok in ("wk-tok-test-123456", "ob-tok-test-123456"):
        st, _, _ = gw.handle_commit_checks_http("POST", "/internal/governance/commit-checks", {"authorization": f"Bearer {role_tok}"}, body)
        assert st == 403
    # Hop > 0 rejected (403)
    hop1 = gw.issue_hop(1)
    st, _, _ = gw.handle_commit_checks_http(
        "POST", "/internal/governance/commit-checks",
        {"authorization": "Bearer op-tok-test-123456", "x-router-bus-hop": hop1}, body,
    )
    assert st == 403
    # Operator succeeds (200)
    st, _, resp = gw.handle_commit_checks_http(
        "POST", "/internal/governance/commit-checks", {"authorization": "Bearer op-tok-test-123456"}, body,
    )
    assert st == 200 and _json.loads(resp)["count"] == 1
    assert reg.get_plan(str(tree)) == (("test_a.py", None),)

    # Clear works
    clear_body = _json.dumps({"worktree_path": str(tree), "checks": None}).encode("utf-8")
    st, _, resp = gw.handle_commit_checks_http(
        "POST", "/internal/governance/commit-checks", {"authorization": "Bearer op-tok-test-123456"}, clear_body,
    )
    assert st == 200 and _json.loads(resp)["cleared"] is True

    # WP3 apply_outcome deterministic states
    pre_err = ContractHookRejection(-32002, "CHECK_PLAN_REQUIRED", "missing")
    assert _build_write_apply_outcome(
        result_data=None, error=pre_err, acceptance_state="EVIDENCE_INCOMPLETE",
        reason_code="GATEWAY_DISPATCH_ERROR", wt_decision=None,
    )["apply_state"] == "not_applied"
    assert _build_write_apply_outcome(
        result_data={"status": "committed", "bundle_sha256": "c" * 64, "exitCode": 0},
        error=None, acceptance_state="EVIDENCE_INCOMPLETE",
        reason_code="WORKTREE_VERIFIER_INCOMPLETE", wt_decision=None,
    )["apply_state"] == "applied_unverified"
    accepted_ao = _build_write_apply_outcome(
        result_data={
            "status": "committed",
            "bundle_sha256": "c" * 64,
            "exitCode": 0,
            "apply_outcome": {"reason_code": "COMMIT_WRITTEN_PENDING_VERIFICATION"},
        },
        error=None, acceptance_state="ACCEPTED",
        reason_code="GATEWAY_COMPLETED_VERIFIED", wt_decision=None,
    )
    assert accepted_ao["apply_state"] == "applied_accepted"
    assert accepted_ao["reason_code"] == "VERIFIED_ACCEPTED"
    assert accepted_ao["safe_next_step"] == "none"
    assert _build_write_apply_outcome(
        result_data=None, error=RuntimeError("socket reset"),
        acceptance_state="EVIDENCE_INCOMPLETE", reason_code="GATEWAY_DISPATCH_ERROR", wt_decision=None,
    )["apply_state"] == "unknown"
