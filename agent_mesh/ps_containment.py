"""Second gate for auto-approving a shell script: nothing may run, redirect or leave the workspace.

The allowlist of commands lives in the contract guard. This module only answers whether an allowed
command could still do more than it says: chain or redirect, evaluate a subexpression, run a helper
program, mutate project files/dirs, expand secrets, or touch a path outside the workspace. A "no"
means the request goes to review, as it did before scripts were auto-approved; nothing is rejected here.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

_GUID = "$([guid]::NewGuid())"
_ENV = r"\$env:(?:TMP|TEMP|PYTHONPATH|PYTHONUTF8|PYTHONDONTWRITEBYTECODE|PYTHONIOENCODING)"
_ENV_ASSIGN_RE = re.compile(rf"^(?:{_ENV}\s*=\s*)+(?P<value>.+)$", re.IGNORECASE | re.DOTALL)
_NEW_DIR_RE = re.compile(
    r"""^\(\s*New-Item\s+-ItemType\s+Directory\s+-Path\s+(?P<path>"[^"$`]*"|'[^']*'|[\w./\\-]+)"""
    r"""(?:\s+-Force)?\s*\)\.FullName$""", re.IGNORECASE)
_VAR_ASSIGN_RE = re.compile(r"^\$(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>.+)$", re.DOTALL)
_LITERAL_RE = re.compile(r"""'(?:[^']|'')*'|"[^"$`]*\"""")
_TOKEN_RE = re.compile(r"""(?:"[^"]*"|'[^']*'|[^\s"'])+""")
_FOREACH_RE = re.compile(
    r"^foreach\s*\(\s*\$(?P<var>\w+)\s+in\s+@\((?P<items>[^)]*)\)\s*\)\s*\{(?P<body>.*)\}$",
    re.IGNORECASE | re.DOTALL,
)
_SAFE_TEMP_DIR_RE = re.compile(
    r"^(?:\.pytest[\w.-]*|out/scratch/[\w./-]+|scratch/[\w./-]+)$",
    re.IGNORECASE,
)
_GET_ITEM_ASSIGN_RE = re.compile(
    r"^\$(?P<dst>\w+)\s*=\s*Get-Item\s+-LiteralPath\s+\$(?P<src>\w+)(?:\s+-Force)?$",
    re.IGNORECASE,
)
_REMOVE_EXPR = r"Remove-Item\s+-LiteralPath\s+\$(?P<target>\w+)(?:\.FullName)?(?:\s+-(?:Recurse|Force))+"
_IF_TEST_PATH_REMOVE_RE = re.compile(
    r"^if\s*\(\s*Test-Path\s+-LiteralPath\s+\$(?P<check>\w+)\s*\)\s*\{\s*" + _REMOVE_EXPR + r"\s*\}$",
    re.IGNORECASE,
)
_IF_REMOVE_RE = re.compile(
    r"^if\s*\(\s*(?:[$!.\w\s]|-(?:eq|ne|and|or|not)\b)+\)\s*\{\s*" + _REMOVE_EXPR + r"\s*\}$",
    re.IGNORECASE,
)
_REMOVE_RE = re.compile(r"^" + _REMOVE_EXPR + r"$", re.IGNORECASE)
_GIT_BLOCKED = (
    "--output", "--ext-diff", "--textconv", "--exec-path",
    "--config-env", "--open-files-in-pager", "--git-dir", "--work-tree",
)
_GIT_BRANCH_FLAGS = frozenset({"-a", "-r", "-v", "-vv", "--all", "--list", "--show-current"})
_RG_BLOCKED = ("--pre", "--hostname-bin", "--search-zip", "--file=")
_RUFF_MUTATING_FLAGS = frozenset({"--fix", "--unsafe-fixes", "--fix-only", "--add-noqa", "-o", "--output-file"})
_SINGLE_SEG_VALIDATE_CMDS = frozenset({"get-content", "get-childitem", "test-path", "new-item"})

PathCheck = Callable[..., tuple[Any, Any]]


def _bare(token: str) -> str:
    return token.strip().strip("'\"")


def _is_safe_temp_target(raw: str) -> bool:
    cleaned = _bare(raw).replace("\\", "/")
    if not cleaned or ".." in cleaned.split("/"):
        return False
    return _SAFE_TEMP_DIR_RE.fullmatch(cleaned) is not None


def _path_ok(value: str, base: Any, validate: PathCheck, *, check_single: bool = False) -> bool:
    for part in re.split(r"[,;]", value):
        part = _bare(part).split("::")[0] if "[" not in part else _bare(part)
        if not part:
            continue
        unified = part.replace("\\", "/")
        if unified.startswith(("~", "//")) or ".." in unified.split("/") or re.match(r"[A-Za-z]{2,}:", unified):
            return False
        if re.match(r"[A-Za-z]:", unified):
            # Checked as text too: a drive path must lie under the workspace on any platform.
            root = str(base).replace("\\", "/").rstrip("/").lower() + "/"
            if not (unified.lower() + "/").startswith(root) or validate(part, base)[1]:
                return False
        elif unified.startswith("/"):
            if validate(part, base)[1]:
                return False
        elif (check_single or "/" in unified or unified.startswith(".")) and validate(part, base)[1]:
            return False
    return True


def _ruff_args_readonly(subcmd: str, rest: list[str]) -> bool:
    words = [_bare(a).lower() for a in rest]
    if any(w in _RUFF_MUTATING_FLAGS or w.startswith(("--output-file=", "--fix=")) for w in words):
        return False
    if subcmd == "format":
        return "--check" in words or "--diff" in words
    return subcmd == "check"


def _stage_ok(stage: str, base: Any, validate: PathCheck, variables: set[str]) -> bool:
    without_literals = _LITERAL_RE.sub(" ", stage)
    # What is left must have no way to run, redirect, group, or interpolate inside double quotes.
    # Single-quoted '...' and $-free "..." literals were already stripped above.
    if re.search(r'[&`<>{}()@"]|\$\(', without_literals):
        return False
    allowed_vars = variables | {"_", "null", "true", "false"}
    for raw_tok in without_literals.split():
        if "$" in raw_tok:
            match = re.fullmatch(r"\$(\w+)(?:\[\d+\])?", raw_tok)
            if not match or match.group(1).lower() not in allowed_vars:
                return False
    tokens = _TOKEN_RE.findall(stage)
    if not tokens:
        return False
    head = _bare(tokens[0]).lower()
    args = tokens[1:]
    words = [_bare(a).lower() for a in args]
    if head == "git":
        if any(
            a == "-c" or a.startswith("-c") or a == "-C" or a.startswith("-C")
            for a in args
        ) or any(w.startswith(_GIT_BLOCKED) for w in words):
            return False
        if words[:1] == ["branch"] and not set(words[1:]) <= _GIT_BRANCH_FLAGS:
            return False
    if head == "rg" and any(
            w == "--file" or w.startswith(_RG_BLOCKED) or re.fullmatch(r"-[a-z]*[zf]", w) for w in words):
        return False
    if head == "ruff" and (not words or not _ruff_args_readonly(words[0], args[1:])):
        return False
    if head in {"python", "python.exe"} and words[:2] == ["-m", "ruff"]:
        if len(words) < 3 or not _ruff_args_readonly(words[2], args[3:]):
            return False
    is_pytest = head == "pytest" or (head in {"python", "python.exe"} and words[:2] == ["-m", "pytest"])
    is_new_item = head == "new-item"
    search = head in {"rg", "select-string"}
    pattern_pending = search and not any(w in {"-e", "--regexp", "-pattern"} for w in words)
    check_single = head in _SINGLE_SEG_VALIDATE_CMDS
    skip_next = False
    expect_basetemp = False
    expect_new_item_path = False
    saw_new_item_path = False
    for token in args:
        value = _bare(token)
        if expect_basetemp:
            expect_basetemp = False
            if not _is_safe_temp_target(value) or not _path_ok(value, base, validate, check_single=True):
                return False
            continue
        if expect_new_item_path:
            expect_new_item_path = False
            saw_new_item_path = True
            if not _is_safe_temp_target(value) or not _path_ok(value, base, validate, check_single=True):
                return False
            continue
        if skip_next:
            skip_next = False
            continue
        if is_pytest:
            if value.lower() == "--basetemp":
                expect_basetemp = True
                continue
            if value.lower().startswith("--basetemp="):
                bt_val = value.split("=", 1)[1]
                if not _is_safe_temp_target(bt_val) or not _path_ok(bt_val, base, validate, check_single=True):
                    return False
                continue
        if is_new_item and value.lower() == "-path":
            expect_new_item_path = True
            continue
        if search and value.lower() in {"-e", "--regexp", "-pattern", "-g", "--glob"}:
            skip_next = True
            continue
        if value.startswith("-"):
            attached = re.split(r"[=:]", value, maxsplit=1)
            if len(attached) == 2 and not _path_ok(attached[1], base, validate):
                return False
            continue
        if value.startswith("$") and not token.startswith("'"):
            match = re.fullmatch(r"\$(\w+)(?:\[\d+\])?", value)
            if not match or match.group(1).lower() not in allowed_vars:
                return False
            continue
        if pattern_pending:
            pattern_pending = False
            continue
        if head == "git" and not re.match(r"[A-Za-z]:", value):
            value = value.split(":", 1)[-1]  # revision:path, for example HEAD:src/app.py
        if head != "write-output" and not _path_ok(value, base, validate, check_single=check_single):
            return False
    if expect_basetemp or expect_new_item_path:
        return False
    if is_new_item and not saw_new_item_path:
        return False
    return True


def _foreach_body_contained(loop: re.Match[str], split_statements: Callable[[str], list[str]]) -> bool:
    raw_items = [item.strip() for item in loop.group("items").split(",") if item.strip()]
    if not raw_items or not all(_is_safe_temp_target(item) for item in raw_items):
        return False
    allowed_rm_vars = {loop.group("var").lower()}
    for raw_line in split_statements(loop.group("body").strip()):
        line = raw_line.strip()
        if not line:
            continue
        gi = _GET_ITEM_ASSIGN_RE.fullmatch(line)
        if gi:
            if gi.group("src").lower() not in allowed_rm_vars:
                return False
            allowed_rm_vars.add(gi.group("dst").lower())
            continue
        itp = _IF_TEST_PATH_REMOVE_RE.fullmatch(line)
        if itp:
            if (
                itp.group("check").lower() not in allowed_rm_vars
                or itp.group("target").lower() not in allowed_rm_vars
            ):
                return False
            continue
        ir = _IF_REMOVE_RE.fullmatch(line)
        if ir:
            if ir.group("target").lower() not in allowed_rm_vars:
                return False
            continue
        rm = _REMOVE_RE.fullmatch(line)
        if rm:
            if rm.group("target").lower() not in allowed_rm_vars:
                return False
            continue
        return False
    return True


def script_stays_contained(
    script: str, base: Any, validate: PathCheck,
    split_statements: Callable[[str], list[str]], split_pipeline: Callable[[str], list[str]],
) -> bool:
    variables: set[str] = set()
    for statement in split_statements(script.replace(_GUID, "GUID")):
        text = statement.strip()
        loop = _FOREACH_RE.match(text)
        if loop:
            if not _foreach_body_contained(loop, split_statements):
                return False
            continue
        env = _ENV_ASSIGN_RE.match(text)
        if env:
            value = env.group("value").strip()
            if value.startswith('"') and value.endswith('"'):
                # "src;$env:PYTHONPATH" only reads another allowed variable; check the rest as a literal.
                value = re.sub(_ENV, "", value, flags=re.IGNORECASE)
            new_dir = _NEW_DIR_RE.match(value)
            if new_dir:
                value = new_dir.group("path")
                if not _is_safe_temp_target(value) or not _path_ok(_bare(value), base, validate, check_single=True):
                    return False
                continue
            if not (_LITERAL_RE.fullmatch(value) or re.fullmatch(_ENV, value, re.IGNORECASE)):
                return False
            if not value.startswith("$") and not _path_ok(_bare(value), base, validate):
                return False
            continue
        assign = _VAR_ASSIGN_RE.match(text)
        if assign:
            value = assign.group("value").strip()
            if value.lower() != "(get-location).path":
                inner = value[2:-1] if value.startswith("@(") and value.endswith(")") else value
                literals = _LITERAL_RE.findall(inner)
                if _LITERAL_RE.sub("", inner).strip(" ,\t\r\n") or not all(
                        _path_ok(_bare(item), base, validate) for item in literals):
                    return False
            variables.add(assign.group("name").lower())
            continue
        stages = split_pipeline(text)
        if not stages or not all(_stage_ok(stage, base, validate, variables) for stage in stages):
            return False
    return True
