"""Facade identity, __all__, isolation, and import-side-effect tests for agent_mesh.hooks."""

from __future__ import annotations

import logging
import os
from pathlib import Path
import subprocess
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MODELS_PUBLIC = frozenset(
    {
        "BREAK_GLASS_CANCEL_REASON",
        "CANCEL_CANONICAL_ID",
        "CancelAuthorizationResult",
        "CapabilityHandler",
        "ContractDispatchContext",
        "ContractHookRejection",
        "ContractPostDispatchResult",
        "DispatchPlan",
        "VALID_CAPABILITY_MODULES",
    }
)

MODELS_PRIVATE = frozenset(
    {
        "_DEFAULT_CANCEL_CAPABILITY",
        "_IDEM_LOCK_STRIPES",
        "_PolicyRuntimeSnapshot",
        "_SAFE_TOKEN_RE",
        "_TERMINAL_ATTEMPT_STATES",
        "_UNTRUSTED_CATALOG_DIRS",
        "_resolve_trusted_catalog_file",
        "_resolve_trusted_file",
    }
)

BUILDERS_PUBLIC = frozenset(
    {
        "build_wp2_enforce_capabilities",
        "build_wp4_production_enforce_capabilities",
        "operator_default_scopes_for_catalog",
        "wp4_production_enforce_requested",
    }
)

BUILDERS_PRIVATE = frozenset(
    {
        "_as_optional_int",
        "_build_meta_tools",
        "_compact_summary",
        "_extract_verifier_verdict",
        "_normalize_allowed_modules",
        "_normalize_ledger_task_id",
        "_normalize_scopes",
        "_parse_cleanup_state",
        "_safe_fs_segment",
        "_sha256_text",
    }
)

SCOPE_PUBLIC = frozenset(
    {
        "can_access_operator_tool",
        "effective_scopes",
        "enforce_exposure_and_modules",
        "idempotency_stripe_lock",
        "mirror_permit_to_ledger",
        "record_break_glass_audit",
        "resolve_cancel_capability",
    }
)

DISCOVERY_PUBLIC = frozenset(
    {
        "build_compact_example",
        "capability_schema",
        "catalog_index",
        "clear_validator_cache",
        "dispatch_capability_handler",
        "get_exposed_tools_for_context",
        "inject_workspace_argument",
        "validate_modular_arguments",
    }
)

HOOKS_PUBLIC = MODELS_PUBLIC | BUILDERS_PUBLIC | SCOPE_PUBLIC | DISCOVERY_PUBLIC
FACADE_PUBLIC = MODELS_PUBLIC | BUILDERS_PUBLIC | frozenset({"GatewayContractHook"})


def test_reexports_preserve_object_identity() -> None:
    import agent_mesh.gateway_contract_hook as facade
    import agent_mesh.hooks as hooks
    import agent_mesh.hooks.contract_builders as builders
    import agent_mesh.hooks.contract_discovery as discovery
    import agent_mesh.hooks.contract_models as models
    import agent_mesh.hooks.contract_scope as scope

    for name in MODELS_PUBLIC:
        assert getattr(models, name) is getattr(hooks, name)
        assert getattr(hooks, name) is getattr(facade, name)

    for name in BUILDERS_PUBLIC:
        assert getattr(builders, name) is getattr(hooks, name)
        assert getattr(hooks, name) is getattr(facade, name)

    for name in SCOPE_PUBLIC:
        assert getattr(scope, name) is getattr(hooks, name)

    for name in DISCOVERY_PUBLIC:
        assert getattr(discovery, name) is getattr(hooks, name)

    for name in MODELS_PRIVATE:
        assert getattr(models, name) is getattr(facade, name)

    for name in BUILDERS_PRIVATE:
        assert getattr(builders, name) is getattr(facade, name)

    assert isinstance(facade.logger, logging.Logger)
    assert facade.logger.name == "agent_mesh.gateway_contract_hook"

    sentinel_attr = "_test_identity_sentinel"
    try:
        setattr(models.ContractHookRejection, sentinel_attr, "same_class_object")
        assert getattr(hooks.ContractHookRejection, sentinel_attr) == "same_class_object"
        assert getattr(facade.ContractHookRejection, sentinel_attr) == "same_class_object"
    finally:
        if hasattr(models.ContractHookRejection, sentinel_attr):
            delattr(models.ContractHookRejection, sentinel_attr)


def test_all_complete_unique_and_resolvable() -> None:
    import agent_mesh.gateway_contract_hook as facade
    import agent_mesh.hooks as hooks
    import agent_mesh.hooks.contract_builders as builders
    import agent_mesh.hooks.contract_discovery as discovery
    import agent_mesh.hooks.contract_models as models
    import agent_mesh.hooks.contract_scope as scope

    expected_sets = (
        (models, MODELS_PUBLIC),
        (builders, BUILDERS_PUBLIC),
        (scope, SCOPE_PUBLIC),
        (discovery, DISCOVERY_PUBLIC),
        (hooks, HOOKS_PUBLIC),
        (facade, FACADE_PUBLIC),
    )
    for mod, expected in expected_sets:
        exported = getattr(mod, "__all__", None)
        assert isinstance(exported, list)
        assert all(isinstance(name, str) for name in exported)
        assert len(exported) == len(set(exported))
        assert set(exported) == expected
        for name in exported:
            assert hasattr(mod, name)


def test_leaf_import_does_not_load_facade(tmp_path: Path) -> None:
    env = dict(os.environ, PYTHONPATH=str(PROJECT_ROOT))
    script = (
        "import sys; "
        "import agent_mesh.hooks.contract_models; "
        "import agent_mesh.hooks.contract_builders; "
        "import agent_mesh.hooks.contract_scope; "
        "import agent_mesh.hooks.contract_discovery; "
        "import agent_mesh.hooks; "
        "assert 'agent_mesh.gateway_contract_hook' not in sys.modules, "
        "f'Unexpected facade import: {sorted(m for m in sys.modules if \"gateway_contract_hook\" in m)}'"
    )
    subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def test_import_has_no_runtime_side_effects(tmp_path: Path) -> None:
    env = dict(os.environ, PYTHONPATH=str(PROJECT_ROOT))
    script = (
        "import os, sys\n"
        "WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND\n"
        "FORBIDDEN_FS = {\n"
        "    'os.mkdir', 'os.rmdir', 'os.remove', 'os.unlink', 'os.rename',\n"
        "    'os.replace', 'os.chmod', 'os.symlink', 'os.link',\n"
        "}\n"
        "def guard(event, args):\n"
        "    if event in ('sqlite3.connect', 'sqlite3.connect/handle', 'socket.connect', 'socket.bind'):\n"
        "        raise RuntimeError(f'Forbidden runtime side effect on import: {event} {args!r}')\n"
        "    if event in FORBIDDEN_FS:\n"
        "        raise RuntimeError(f'Forbidden filesystem mutation on import: {event} {args!r}')\n"
        "    if event == 'open':\n"
        "        _path, mode, flags = args\n"
        "        if mode is not None and any(ch in mode for ch in 'wax+'):\n"
        "            raise RuntimeError(f'Forbidden write open on import: {args!r}')\n"
        "        if mode is None and isinstance(flags, int) and (flags & WRITE_FLAGS):\n"
        "            raise RuntimeError(f'Forbidden write flags open on import: {args!r}')\n"
        "sys.addaudithook(guard)\n"
        "import agent_mesh.hooks.contract_models\n"
        "import agent_mesh.hooks.contract_builders\n"
        "import agent_mesh.hooks.contract_scope\n"
        "import agent_mesh.hooks.contract_discovery\n"
        "import agent_mesh.hooks\n"
        "import agent_mesh.gateway_contract_hook\n"
    )
    subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert list(tmp_path.iterdir()) == []


def test_legacy_explicit_and_wildcard_imports() -> None:
    import agent_mesh.gateway_contract_hook as facade
    import agent_mesh.hooks.contract_builders as builders
    import agent_mesh.hooks.contract_models as models
    from agent_mesh.gateway_contract_hook import (
        ContractDispatchContext,
        ContractHookRejection,
        GatewayContractHook,
        _PolicyRuntimeSnapshot,
        _normalize_allowed_modules,
        wp4_production_enforce_requested,
    )

    assert GatewayContractHook is facade.GatewayContractHook
    assert ContractHookRejection is models.ContractHookRejection
    assert ContractDispatchContext is models.ContractDispatchContext
    assert wp4_production_enforce_requested is builders.wp4_production_enforce_requested
    assert _PolicyRuntimeSnapshot is models._PolicyRuntimeSnapshot
    assert _normalize_allowed_modules is builders._normalize_allowed_modules

    wildcard_ns: dict[str, object] = {}
    exec("from agent_mesh.gateway_contract_hook import *", wildcard_ns)
    imported_names = {k for k in wildcard_ns if k != "__builtins__"}
    assert imported_names == FACADE_PUBLIC
    for name in FACADE_PUBLIC:
        assert wildcard_ns[name] is getattr(facade, name)
