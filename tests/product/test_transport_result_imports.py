"""Direct execution should not initialize an unused HTTP client stack."""
import json
import os
from pathlib import Path
import subprocess
import sys
import pytest


def test_direct_execution_import_does_not_load_qwen_http_stack():
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]))
    script = "import sys,json;import agent_mesh.execution;print(json.dumps([m for m in ('urllib.request','http.client','ssl','agent_mesh.qwen_shell_transport') if m in sys.modules]))"
    proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
    assert json.loads(proc.stdout) == []


def test_result_class_identity_compatible_with_public_imports():
    from agent_mesh.transport_result import QwenTransportResult
    from agent_mesh.qwen_shell_transport import QwenTransportResult as public_result
    from agent_mesh.execution import QwenTransportResult as execution_result
    assert public_result is execution_result is QwenTransportResult
    result = QwenTransportResult(23, b"\x00\xffhello", b"\xfeerr", {"complete_tree": True})
    artifact = result.to_a2a_dict(cwd=Path("workspace"), elapsed_s=1.234567)
    import base64
    import hashlib
    import pickle
    assert artifact["exitCode"] == 23
    assert base64.b64decode(artifact["stdout_b64"]) == result.stdout_bytes
    assert base64.b64decode(artifact["stderr_b64"]) == result.stderr_bytes
    assert artifact["sha256_stdout"] == hashlib.sha256(result.stdout_bytes).hexdigest()
    assert artifact["execution"] == {"complete_tree": True}
    assert artifact["elapsed_s"] == 1.2346
    assert pickle.loads(pickle.dumps(result)) == result


@pytest.mark.windows_only
def test_stdlib_guardian_runs_without_site_but_target_keeps_normal_startup(tmp_path):
    import shutil
    from agent_mesh.execution import ExecutionManager
    source = Path(__file__).resolve().parents[2] / "agent_mesh"
    copied = tmp_path / "installed_like" / "agent_mesh"
    copied.mkdir(parents=True)
    for module in source.glob("*.py"):
        shutil.copy2(module, copied / module.name)
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    help_result = subprocess.run([sys.executable, "-S", str(copied / "guardian.py"), "--help"],
                                 cwd=tmp_path, env=env, capture_output=True, text=True, check=True)
    assert "run_dir" in help_result.stdout
    manager = ExecutionManager(tmp_path / "state", workspace=tmp_path)
    result = manager.execute([sys.executable, "-c", "import sys; print(sys.flags.no_site)"],
                             cwd=tmp_path, deadline_s=10)
    assert result.exit_code == 0
    assert result.stdout.strip() == "0"
    assert result.execution["cleanup_state"] == "verified"
    assert result.execution["complete_tree"] is True
