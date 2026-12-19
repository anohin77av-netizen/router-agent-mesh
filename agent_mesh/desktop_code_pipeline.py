"""Desktop code-authoring pipeline for extracting and safely staging LLM-authored modules."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
from typing import Final

_ROUTER_PATH_SEGMENTS: Final[frozenset[str]] = frozenset(
    {"agent_mesh", "tool_broker", "router_shared"}
)
_MK1_COM_MODULES: Final[tuple[str, ...]] = ("win32com", "pythoncom")

_LANGUAGE_ALIASES: Final[dict[str, str]] = {
    "py": "python",
    "python": "python",
    "python3": "python",
    "js": "javascript",
    "javascript": "javascript",
    "ts": "typescript",
    "typescript": "typescript",
    "sh": "shell",
    "bash": "shell",
    "shell": "shell",
    "zsh": "shell",
    "yml": "yaml",
    "yaml": "yaml",
    "ps1": "powershell",
    "powershell": "powershell",
    "pwsh": "powershell",
}

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")

_SECRET_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".env", ".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".token"}
)
_SECRET_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        ".env",
        "tokens.json",
        "auth.json",
        "credentials.json",
        ".credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.toml",
        ".mcp.json",
        "mcp_config.json",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        "htpasswd",
        ".git-credentials",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
_SECRET_BASENAME_RE = re.compile(
    r"^(?:"
    r"\.env(?:\..+)?"
    r"|\.?secrets?\.(?:json|ya?ml|toml|env|ini|txt|cfg|conf)"
    r"|\.?credentials?\.(?:json|ya?ml|toml|txt)"
    r"|(?:auth|tokens?|api[_-]?key|password)\.(?:json|txt|env|ini)"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?"
    r")$",
    re.IGNORECASE,
)

_MK7_CODE_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(?i)\bbearer\s+(?!<redacted>|\*{3,})[A-Za-z0-9._\-]{12,}"),
    re.compile(
        r"(?<![A-Za-z0-9])(?:"
        r"sk-[A-Za-z0-9_-]{16,}"
        r"|gh[pousr]_[A-Za-z0-9]{20,}"
        r"|github_pat_[A-Za-z0-9_]{20,}"
        r"|AIza[0-9A-Za-z_-]{20,}"
        r"|hf_[A-Za-z0-9]{20,}"
        r"|glpat-[A-Za-z0-9_-]{20,}"
        r"|xox[baprs]-[A-Za-z0-9-]{10,}"
        r"|ya29\.[A-Za-z0-9._-]{20,}"
        r"|AKIA[0-9A-Z]{16}"
        r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"
        r")"
    ),
    re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"),
    re.compile(
        r"""(?i)\b(?:api[_-]?key|password|passwd|secret|private[_-]?key|auth[_-]?token|access[_-]?token)\b"""
        r"""\s*[:=]\s*(['"])(?!<redacted>|\*{3,}|\.{3})[^'"\r\n]{8,}\1"""
    ),
)

_MK1_TEXT_FALLBACK_RE = re.compile(r"\b(?:win32com|pythoncom)(?:\.\w+)?\b")


class DesktopCodePipelineError(ValueError):
    """Base error for desktop-authored code extraction and staging."""

    code: str = "DESKTOP_CODE_PIPELINE_ERROR"


class PathContainmentError(DesktopCodePipelineError):
    """Raised when target_rel_path escapes staging_root or targets a forbidden path."""

    code: str = "PATH_CONTAINMENT_ERROR"


class SecretScanError(DesktopCodePipelineError):
    """Raised when MK7 detects a secret filename or hardcoded token."""

    code: str = "MK7_SECRET_BLOCKED"


class ComImportPolicyError(DesktopCodePipelineError):
    """Raised when MK1 forbids win32com/pythoncom imports inside router paths."""

    code: str = "MK1_COM_IMPORT_FORBIDDEN"


def _normalize_language(lang: str | None) -> str | None:
    if lang is None:
        return None
    cleaned = lang.strip().lower()
    if not cleaned:
        return ""
    return _LANGUAGE_ALIASES.get(cleaned, cleaned)


def extract_code_blocks(markdown_text: str, language: str | None = None) -> list[str]:
    """Extract non-empty fenced code blocks from markdown text.

    When ``language`` is provided, matches blocks whose fence language tag
    normalizes to the same language (e.g. ``"py"`` and ``"python"``).
    """
    if not isinstance(markdown_text, str) or not markdown_text:
        return []
    wanted = _normalize_language(language)
    lines = markdown_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    blocks: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    block_lang = ""
    buf: list[str] = []

    for line in lines:
        if not in_fence:
            match = _FENCE_OPEN_RE.match(line)
            if not match:
                continue
            delim = match.group(1)
            info = match.group(2).strip()
            # Backtick info strings in CommonMark cannot contain backticks.
            if delim[0] == "`" and "`" in info:
                continue
            in_fence = True
            fence_char = delim[0]
            fence_len = len(delim)
            raw_tag = info.split()[0] if info else ""
            block_lang = _normalize_language(raw_tag) or ""
            buf = []
            continue

        stripped = line.strip()
        if (
            len(stripped) >= fence_len
            and set(stripped) == {fence_char}
            and len(line) - len(line.lstrip(" ")) <= 3
        ):
            content = "\n".join(buf).replace("\u00a0", " ")
            if content.strip() and (wanted is None or block_lang == wanted):
                blocks.append(content)
            in_fence = False
            fence_char = ""
            fence_len = 0
            block_lang = ""
            buf = []
        else:
            buf.append(line)

    if not blocks and wanted in (None, "python"):
        normalized = markdown_text.replace("\r\n", "\n").replace("\r", "\n").replace("\u00a0", " ")
        # 1) Try JSON object payload `{"code": "..."}` (single-node UIA-safe format).
        json_start = normalized.find('{"code"')
        if json_start == -1:
            json_start = normalized.find("{")
        if json_start != -1:
            try:
                obj, _ = json.JSONDecoder().raw_decode(normalized[json_start:])
                if isinstance(obj, dict) and isinstance(obj.get("code"), str) and obj["code"].strip():
                    return [obj["code"].replace("\u00a0", " ")]
            except json.JSONDecodeError:
                pass

        # 2) Unfenced Chromium/Qwen innerText DOM code block starting with `"python\n..."`
        dom_lines = [ln for ln in normalized.split("\n")]
        start_idx = 0
        while start_idx < len(dom_lines) and dom_lines[start_idx].strip().lower() in {
            "",
            "ответ gemini",
            "gemini's response",
        }:
            start_idx += 1
        if start_idx + 1 < len(dom_lines) and dom_lines[start_idx].strip().lower() in {"python", "py"}:
            body_lines = dom_lines[start_idx + 1 :]
            gutter_n = 0
            while gutter_n < len(body_lines) and body_lines[gutter_n].strip() == str(gutter_n + 1):
                gutter_n += 1
            if gutter_n:
                body_lines = body_lines[gutter_n:]
            first_code = next((ln.lstrip() for ln in body_lines if ln.strip()), "")
            if first_code.startswith(("import ", "from ", "def ", "class ", "async def ", "@", '"""', "'''", "#")):
                body = "\n".join(body_lines)
                if body.strip():
                    blocks.append(body)

    return blocks


def _validate_secret_filename(parts: tuple[str, ...]) -> None:
    lowered = [part.lower() for part in parts]
    if ".git" in lowered:
        raise PathContainmentError("Refusing to stage inside .git directory")
    filename = lowered[-1]
    if filename in _SECRET_FILENAMES or _SECRET_BASENAME_RE.match(filename):
        raise SecretScanError(f"MK7_SECRET_BLOCKED: forbidden secret target filename {parts[-1]!r}")
    for ext in _SECRET_EXTENSIONS:
        if filename.endswith(ext):
            raise SecretScanError(f"MK7_SECRET_BLOCKED: forbidden secret file extension in {parts[-1]!r}")
    joined = "/".join(lowered)
    if ".codex/auth.json" in joined or ".claude/.credentials.json" in joined:
        raise SecretScanError("MK7_SECRET_BLOCKED: forbidden credential file target path")


def _validate_target_path(target_rel_path: str, staging_root: Path) -> Path:
    if not isinstance(target_rel_path, str) or not target_rel_path.strip():
        raise PathContainmentError("target_rel_path must be a non-empty relative path")
    if "\x00" in target_rel_path:
        raise PathContainmentError("target_rel_path must not contain null bytes")
    raw = target_rel_path.strip()
    if raw.startswith(("/", "\\")) or Path(raw).is_absolute() or PureWindowsPath(raw).drive:
        raise PathContainmentError(f"Absolute or drive-qualified target_rel_path is forbidden: {raw!r}")

    segments = [seg for seg in re.split(r"[\\/]+", raw) if seg != ""]
    if not segments:
        raise PathContainmentError(f"Invalid target_rel_path: {raw!r}")
    for seg in segments:
        if seg in {".", ".."} or ":" in seg:
            raise PathContainmentError(f"Path traversal or drive segment forbidden in {raw!r}")

    parts = tuple(segments)
    _validate_secret_filename(parts)

    root = Path(staging_root)
    root_resolved = root.resolve()
    cur = root
    for seg in parts:
        cur = cur / seg
        if cur.is_symlink():
            try:
                link_target = Path(os.readlink(cur))
                resolved_link = (
                    link_target.resolve()
                    if link_target.is_absolute()
                    else (cur.parent / link_target).resolve()
                )
            except OSError as exc:
                raise PathContainmentError(f"Unresolvable symlink in target path: {cur.name}") from exc
            if not resolved_link.is_relative_to(root_resolved):
                raise PathContainmentError(
                    f"Symlink escape detected in staging path segment {seg!r}"
                )
        elif cur.exists() and not cur.resolve().is_relative_to(root_resolved):
            raise PathContainmentError(
                f"Path escape detected in staging path segment {seg!r}"
            )

    candidate = root.joinpath(*parts)
    resolved_target = candidate.resolve()
    if not resolved_target.is_relative_to(root_resolved) or resolved_target == root_resolved:
        raise PathContainmentError(
            f"Resolved target path escapes staging_root: {target_rel_path!r}"
        )
    return resolved_target


def _is_router_path(resolved_target: Path) -> bool:
    return any(part.lower() in _ROUTER_PATH_SEGMENTS for part in resolved_target.parts)


def _is_forbidden_com_module(name: str | None) -> bool:
    if not name:
        return False
    lowered = name.strip().lower()
    return any(lowered == mod or lowered.startswith(mod + ".") for mod in _MK1_COM_MODULES)


def _scan_mk1_com_imports(code: str, *, language: str | None) -> None:
    norm_lang = _normalize_language(language)
    if norm_lang in (None, "", "python"):
        try:
            tree = ast.parse(code)
        except SyntaxError:
            if _MK1_TEXT_FALLBACK_RE.search(code):
                raise ComImportPolicyError(
                    "MK1_COM_IMPORT_FORBIDDEN: win32com/pythoncom reference forbidden inside router paths"
                ) from None
            return
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _is_forbidden_com_module(alias.name):
                        raise ComImportPolicyError(
                            f"MK1_COM_IMPORT_FORBIDDEN: import {alias.name} forbidden in router paths"
                        )
            elif isinstance(node, ast.ImportFrom):
                if _is_forbidden_com_module(node.module):
                    raise ComImportPolicyError(
                        f"MK1_COM_IMPORT_FORBIDDEN: from {node.module} import ... forbidden in router paths"
                    )
            elif isinstance(node, ast.Call):
                func = node.func
                func_name = (
                    func.id
                    if isinstance(func, ast.Name)
                    else func.attr
                    if isinstance(func, ast.Attribute)
                    else ""
                )
                if func_name in {"import_module", "__import__"} and node.args:
                    first = node.args[0]
                    if (
                        isinstance(first, ast.Constant)
                        and isinstance(first.value, str)
                        and _is_forbidden_com_module(first.value)
                    ):
                        raise ComImportPolicyError(
                            f"MK1_COM_IMPORT_FORBIDDEN: dynamic import {first.value!r} forbidden in router paths"
                        )
    elif _MK1_TEXT_FALLBACK_RE.search(code):
        raise ComImportPolicyError(
            "MK1_COM_IMPORT_FORBIDDEN: win32com/pythoncom reference forbidden inside router paths"
        )


def _scan_mk7_code_secrets(code: str) -> None:
    for pattern in _MK7_CODE_PATTERNS:
        if pattern.search(code):
            raise SecretScanError(
                "MK7_SECRET_BLOCKED: hardcoded secret or credential literal detected in authored code"
            )


def _atomic_write_text(dest: Path, text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{secrets.token_hex(6)}")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
        os.replace(tmp, dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def stage_desktop_authored_module(
    reply_text: str,
    target_rel_path: str,
    staging_root: Path,
    *,
    language: str | None = "python",
    block_index: int = 0,
) -> Path:
    """Extract a fenced code block from a desktop reply, validate MK1/MK7/containment, and stage to disk."""
    resolved_target = _validate_target_path(target_rel_path, Path(staging_root))
    blocks = extract_code_blocks(reply_text, language=language)
    if not blocks:
        raise DesktopCodePipelineError(
            f"No non-empty fenced code blocks found for language={language!r}"
        )
    if block_index < 0 or block_index >= len(blocks):
        raise DesktopCodePipelineError(
            f"block_index {block_index} out of range (found {len(blocks)} blocks)"
        )
    code = blocks[block_index]

    _scan_mk7_code_secrets(code)
    if _is_router_path(resolved_target):
        _scan_mk1_com_imports(code, language=language)

    payload = code if code.endswith("\n") else code + "\n"
    _atomic_write_text(resolved_target, payload)
    return resolved_target


def stage_desktop_authored_bundle(
    reply_text: str,
    target_rel_path: str,
    staging_root: Path,
    *,
    language: str | None = "python",
    block_index: int = 0,
    allowed_targets: tuple[str, ...] | list[str] | None = None,
) -> list[Path]:
    """Stage single or multi-file (JSON `{\"files\": {...}}`) Desktop replies with MK1/MK7 validation."""
    if isinstance(reply_text, str):
        normalized = reply_text.replace("\r\n", "\n").replace("\r", "\n")
        idx = normalized.find('{"files"')
        if idx == -1:
            idx = normalized.find("{")
        if idx != -1:
            try:
                obj, _ = json.JSONDecoder().raw_decode(normalized[idx:])
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict) and isinstance(obj.get("files"), dict) and obj["files"]:
                allowed_set = set(allowed_targets) if allowed_targets is not None else None
                staged: list[Path] = []
                root = Path(staging_root)
                for rel_raw, code in obj["files"].items():
                    if not isinstance(rel_raw, str) or not isinstance(code, str) or not code.strip():
                        raise DesktopCodePipelineError("Multi-file bundle entries must have non-empty paths and strings")
                    clean_rel = rel_raw.strip().replace("\\", "/")
                    if allowed_set is not None and clean_rel not in allowed_set:
                        raise PathContainmentError(f"File {clean_rel!r} is outside allowed_targets")
                    resolved_target = _validate_target_path(clean_rel, root)
                    _scan_mk7_code_secrets(code)
                    if _is_router_path(resolved_target):
                        _scan_mk1_com_imports(code, language=language)
                    payload = code if code.endswith("\n") else code + "\n"
                    _atomic_write_text(resolved_target, payload)
                    staged.append(resolved_target)
                return staged
    return [
        stage_desktop_authored_module(
            reply_text,
            target_rel_path,
            staging_root,
            language=language,
            block_index=block_index,
        )
    ]
