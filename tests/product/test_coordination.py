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
