"""The distributed landing page must describe the package being installed."""
from pathlib import Path
import ast
import re
import zipfile

from scripts.build_mesh_release import _stage_allowlisted_tree, create_source_archive, standalone_readme

ROOT = Path(__file__).resolve().parents[2]


def test_release_landing_page_is_agent_mesh_not_entire_router(tmp_path):
    stage = tmp_path / "stage"
    _stage_allowlisted_tree(ROOT, stage)
    text = (stage / "README.md").read_text(encoding="utf-8")
    assert text.startswith("# Router Agent Mesh\n")
    assert "python -m pip install" in text
    assert "agent-mesh init" in text
    assert "Smart Router** работает как" not in text


def test_source_zip_has_same_product_landing_page(tmp_path):
    archive = create_source_archive(ROOT, tmp_path / "source.zip")
    with zipfile.ZipFile(archive) as source:
        text = source.read("README.md").decode("utf-8")
        assert text == standalone_readme(ROOT)
        local_links = re.findall(r"\]\((docs/agent_mesh/[^)#]+)", text)
        assert local_links
        assert all(link in source.namelist() for link in local_links)


def test_standalone_test_suite_does_not_import_router_integration(tmp_path):
    archive = create_source_archive(ROOT, tmp_path / "source.zip")
    with zipfile.ZipFile(archive) as source:
        for name in source.namelist():
            if name.startswith("tests/product/") and name.endswith(".py"):
                tree = ast.parse(source.read(name), filename=name)
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        assert not (node.module or "").startswith(("router_shared", "tool_broker")), name
