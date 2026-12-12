"""Lightweight command result shared by direct execution and Qwen HTTP transport."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
from typing import Any, Mapping


@dataclass(frozen=True)
class QwenTransportResult:
    """Exact result of a command executed through the Qwen shell transport."""

    exit_code: int
    stdout_bytes: bytes
    stderr_bytes: bytes
    execution: Mapping[str, Any] = field(default_factory=dict)

    @property
    def stdout(self) -> str:
        """UTF-8 text representation with replacement of malformed bytes."""
        return self.stdout_bytes.decode("utf-8", "replace")

    @property
    def stderr(self) -> str:
        """UTF-8 text representation with replacement of malformed bytes."""
        return self.stderr_bytes.decode("utf-8", "replace")

    @property
    def stdout_b64(self) -> str:
        """Base64 representation of raw stdout bytes."""
        return base64.b64encode(self.stdout_bytes).decode("ascii")

    @property
    def stderr_b64(self) -> str:
        """Base64 representation of raw stderr bytes."""
        return base64.b64encode(self.stderr_bytes).decode("ascii")

    def to_a2a_dict(self, *, cwd: str | Path | None = None, elapsed_s: float | None = None) -> dict[str, Any]:
        """Serialize transport result into an A2A-compatible artifact payload."""
        data: dict[str, Any] = {
            "exitCode": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_b64": self.stdout_b64,
            "stderr_b64": self.stderr_b64,
            "sha256_stdout": hashlib.sha256(self.stdout_bytes).hexdigest(),
            "sha256_stderr": hashlib.sha256(self.stderr_bytes).hexdigest(),
        }
        if cwd is not None:
            data["cwd"] = str(cwd)
        if elapsed_s is not None:
            data["elapsed_s"] = round(elapsed_s, 4)
        if self.execution:
            data["execution"] = dict(self.execution)
        return data

