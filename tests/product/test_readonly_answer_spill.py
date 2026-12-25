"""Oversized-answer files written by the router must not look like a project mutation."""
from __future__ import annotations

from pathlib import Path

import pytest

from agent_mesh.hooks.readonly_manifest import snapshot

_ID = "0123456789abcdef0123456789abcdef"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path.resolve() / "project"
    (root / "scratch" / "artifacts").mkdir(parents=True)
    (root / "main.py").write_text("x = 1\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("name", [f"{_ID}.json", f"{_ID}.meta.json"])
def test_generated_answer_is_not_a_mutation(project: Path, name: str) -> None:
    before = snapshot(str(project))
    assert before is not None
    target = project / "scratch" / "artifacts" / name
    target.write_text("{}", encoding="utf-8")
    assert snapshot(str(project)) == before
    target.unlink()
    assert snapshot(str(project)) == before


@pytest.mark.parametrize(
    "rel",
    [
        "scratch/artifacts/notes.json",
        f"scratch/artifacts/{_ID}.py",
        f"scratch/artifacts/{_ID}.json.py",
        f"scratch/artifacts/{_ID[:-1]}.json",
        f"scratch/artifacts/sub/{_ID}.json",
        f"scratch/{_ID}.json",
        f"other/scratch/artifacts/{_ID}.json",
        "main.py",
    ],
)
def test_everything_else_is_still_guarded(project: Path, rel: str) -> None:
    before = snapshot(str(project))
    target = project / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed", encoding="utf-8")
    after = snapshot(str(project))
    assert before is not None and after is not None and after != before


def test_directory_with_generated_name_is_still_guarded(project: Path) -> None:
    before = snapshot(str(project))
    (project / "scratch" / "artifacts" / f"{_ID}.json").mkdir()
    assert snapshot(str(project)) != before
