#!/usr/bin/env python
"""Run a one-shot DSH executor under the router contract.

Ported from router_v6/scripts/dsh_headless.py so `python -m agent_mesh.dsh_headless`
works regardless of working directory or installed package layout.

The key is lifted out of `<DSH_HOME>/.credentials.yaml` into the child environment
WITHOUT printing it, then every argument is forwarded to `dsh --profile headless`.
"""

from __future__ import annotations

from collections.abc import Sequence
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CREDENTIALS_TEMPLATE = r"(?m)^\s*DEEPSEEK_API_KEY\s*:\s*(\S+)\s*$"
# Without APPDATA a relative path would point into the current project, and its script would get the key.
_APPDATA = Path(os.environ.get("APPDATA", ""))
DEFAULT_NODE_BIN = (
    _APPDATA / "npm/node_modules/@deepseek-ai/dsh/lib/bin.js" if _APPDATA.is_absolute()
    else Path.home() / ".npm-global/lib/node_modules/@deepseek-ai/dsh/lib/bin.js"
)
# The VS Code extension keeps its own copy of DSH; use it only when no other CLI is installed.
_VSCODE_NODE_BIN = Path.home() / ".dsh-vscode/server/node_modules/@deepseek-ai/dsh/lib/bin.js"
if not DEFAULT_NODE_BIN.is_file() and shutil.which("dsh") is None and _VSCODE_NODE_BIN.is_file():
    DEFAULT_NODE_BIN = _VSCODE_NODE_BIN
DSH_HOME = Path(os.environ.get("DSH_HOME") or Path.home() / ".dsh")
_FAST_PATCH_YAML = "- id: router-v7\n  disabled: true\n"
_WITH_V7_STDIO_FLAGS = frozenset({"--with-v7-stdio"})
_FAST_FLAGS = frozenset({"--fast", "--no-stdio-v7"})


def _token_from_store() -> str | None:
    """Return the stored DeepSeek key, or None. Never logs its value."""
    path = DSH_HOME / ".credentials.yaml"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(CREDENTIALS_TEMPLATE, text)
    return match.group(1) if match else None


def _parse_wrapper_args(argv: Sequence[str]) -> tuple[list[str], bool]:
    """Strip wrapper-only flags and return `(forwarded_argv, with_v7_stdio)`."""
    with_v7_stdio = os.environ.get("DSH_WITH_V7_STDIO") == "1"
    forwarded: list[str] = []
    passthrough = False
    for arg in argv:
        if passthrough:
            forwarded.append(arg)
            continue
        if arg == "--":
            passthrough = True
            forwarded.append(arg)
            continue
        if arg in _WITH_V7_STDIO_FLAGS:
            with_v7_stdio = True
            continue
        if arg in _FAST_FLAGS:
            with_v7_stdio = False
            continue
        forwarded.append(arg)
    return forwarded, with_v7_stdio


def build_dsh_command(argv: Sequence[str], *, patch_path: str | None = None) -> tuple[list[str], bool]:
    """Assemble the `dsh --profile headless` command and return `(command, with_v7_stdio)`."""
    forwarded_argv, with_v7_stdio = _parse_wrapper_args(argv)
    if DEFAULT_NODE_BIN.is_file():
        node_exe = shutil.which("node.exe") or shutil.which("node") or "node"
        command = [node_exe, str(DEFAULT_NODE_BIN)]
    else:  # fallback for a differently installed CLI
        dsh_exe = shutil.which("dsh.cmd") or shutil.which("dsh") or "dsh"
        command = [dsh_exe]
    command += ["--profile", "headless"]
    if not with_v7_stdio and patch_path:
        command += ["--patch", patch_path]
    command += forwarded_argv
    return command, with_v7_stdio


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in {"-h", "--help"} and len(raw_argv) == 1:
        print("usage: python -m agent_mesh.dsh_headless [--json] [--session-id ID] [--with-v7-stdio|--fast] PROMPT")
        return 0
    env = dict(os.environ)
    if not env.get("DEEPSEEK_API_KEY"):
        key = _token_from_store()
        if not key:
            print(
                "dsh_headless: no DEEPSEEK_API_KEY in the environment and none in "
                f"{DSH_HOME / '.credentials.yaml'}; open the DSH Models page once or export it.",
                file=sys.stderr,
            )
            return 2
        env["DEEPSEEK_API_KEY"] = key
        print("dsh_headless: key taken from the DSH credential store", file=sys.stderr)

    _, with_v7_stdio = build_dsh_command(raw_argv)
    patch_path: str | None = None
    try:
        if not with_v7_stdio:
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".yml",
                delete=False,
                encoding="utf-8",
            ) as tmp:
                patch_path = tmp.name
                tmp.write(_FAST_PATCH_YAML)
        command, _ = build_dsh_command(raw_argv, patch_path=patch_path)
        return subprocess.run(command, env=env).returncode
    finally:
        if patch_path is not None:
            try:
                Path(patch_path).unlink(missing_ok=True)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
