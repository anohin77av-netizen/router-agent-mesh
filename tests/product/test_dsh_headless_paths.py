"""The DSH wrapper never runs a script found relative to the current project."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("appdata", [None, "", "relative/dir"])
def test_node_script_path_is_never_relative(tmp_path, appdata):
    env = {k: v for k, v in os.environ.items() if k != "APPDATA"}
    env["PYTHONPATH"] = str(ROOT)
    if appdata is not None:
        env["APPDATA"] = appdata
    out = subprocess.run(
        [sys.executable, "-c", "from agent_mesh import dsh_headless as d; print(d.DEFAULT_NODE_BIN.is_absolute())"],
        cwd=tmp_path, env=env, capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out == "True"
