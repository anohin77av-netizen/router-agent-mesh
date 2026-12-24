from __future__ import annotations

from agent_mesh.safe_git import git_command, git_env, linked_gitdir, _is_link_or_reparse

from pathlib import Path
import logging
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    pass

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^-]{0,127}$")
SAFE_TASK_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def validate_safe_identifier(value: str, field_name: str = "id") -> str:
    if not value or not _SAFE_ID_RE.match(value) or ".." in value or value.endswith(".lock"):
        raise ValueError(f"Unsafe {field_name}: {value!r}")
    return value


def validate_safe_git_ref(ref: str) -> str:
    if (
        not ref
        or ref.startswith("-")
        or ".." in ref
        or "@{" in ref
        or ref.endswith(".lock")
        or not _SAFE_REF_RE.match(ref)
    ):
        raise ValueError(f"Unsafe git base_ref: {ref!r}")
    return ref


@dataclass(frozen=True)
class WorktreeInfo:
    agent_id: str
    task_id: str
    branch: str
    worktree_path: str
    base_ref: str


@dataclass(frozen=True)
class IsolatedWorktree:
    task_id: str
    agent: str
    branch_name: str
    path: Path
    base_ref: str


_SECRET_TEMPLATES = (".example", ".sample", ".template", ".dist")


def is_secret_file_name(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    if name.endswith(_SECRET_TEMPLATES):
        return False
    return name == ".env" or name.startswith(".env.") or name.endswith((".pem", ".key", ".pfx", ".p12"))


class GitWorktreeManager:
    """Manages isolated git worktree checkouts with verification, safety, and patch extraction."""

    def __init__(
        self,
        repo_root: str | Path,
        supervisor: Any | None = None,
        *,
        worktrees_dir: str = ".worktrees",
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.supervisor = supervisor
        self.worktrees_dir = self.repo_root / worktrees_dir
        if self.worktrees_dir.parent != self.repo_root or _is_link_or_reparse(self.worktrees_dir):
            raise ValueError("Invalid worktree directory")
        self.worktrees_root = self.worktrees_dir
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)

    def _ensure_git_exclude(self) -> None:
        git_dir = self.repo_root / ".git"
        if any(_is_link_or_reparse(item) for item in (git_dir, git_dir / "info", git_dir / "info" / "exclude")):
            raise ValueError("Unsafe exclude path")
        if git_dir.is_dir():
            exclude_file = git_dir / "info" / "exclude"
            exclude_file.parent.mkdir(parents=True, exist_ok=True)
            existing = exclude_file.read_text(encoding="utf-8") if exclude_file.exists() else ""
            lines = existing.splitlines()
            if ".worktrees/" not in lines or ".mk4_run/" not in lines:
                prefix = "" if (not existing or existing.endswith("\n")) else "\n"
                exclude_file.write_text(existing + f"{prefix}.worktrees/\n.mk4_run/\n", encoding="utf-8")

    def create_worktree(self, agent_id: str, task_id: str, base_ref: str = "HEAD") -> WorktreeInfo:
        validate_safe_identifier(agent_id, "agent_id")
        validate_safe_identifier(task_id, "task_id")
        validate_safe_git_ref(base_ref)

        self._ensure_git_exclude()
        wt_path = (self.worktrees_dir / f"wt_{agent_id}_{task_id}").resolve()
        if wt_path.parent != self.worktrees_dir or wt_path.name != f"wt_{agent_id}_{task_id}":
            raise ValueError("Resolved worktree path escapes .worktrees directory")
        if wt_path.exists():
            raise FileExistsError(f"Worktree path already exists: {wt_path}")

        branch = f"wt/{agent_id}/{task_id}"
        subprocess.run(
            git_command(self.repo_root, "worktree", "add", "-B", branch, str(wt_path), base_ref),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
            cwd=str(self.repo_root),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return WorktreeInfo(
            agent_id=agent_id,
            task_id=task_id,
            branch=branch,
            worktree_path=str(wt_path),
            base_ref=base_ref,
        )

    def create_task_worktree(
        self,
        *,
        agent: str,
        task_id: str | None = None,
        base_ref: str = "HEAD",
    ) -> IsolatedWorktree:
        validate_safe_git_ref(base_ref)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        raw_id = task_id or f"T_{ts}_{secrets.token_hex(3)}"
        clean_id = SAFE_TASK_RE.sub("_", raw_id)[:64]
        clean_agent = SAFE_TASK_RE.sub("_", agent)[:24]
        folder_name = f"{clean_id}_{clean_agent}"
        wt_path = (self.worktrees_dir / folder_name).resolve()
        if wt_path.parent != self.worktrees_dir or wt_path.name != folder_name or wt_path.exists():
            raise ValueError("Invalid or occupied worktree path")
        branch_name = f"WT/{folder_name}"

        self._ensure_git_exclude()
        if self.supervisor is not None and hasattr(self.supervisor, "execute"):
            res = self.supervisor.execute(
                git_command(self.repo_root, "worktree", "add", "-b", branch_name, str(wt_path), base_ref),
                extra_env=git_env(), clean_env=True,
                cwd=self.repo_root,
                deadline_s=30.0,
            )
            if res.exit_code != 0:
                raise RuntimeError(
                    f"git worktree add failed (exit={res.exit_code}): {res.stderr.strip()}"
                )
        else:
            subprocess.run(
                git_command(self.repo_root, "worktree", "add", "-b", branch_name, str(wt_path), base_ref),
                env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
                cwd=str(self.repo_root),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        return IsolatedWorktree(
            task_id=clean_id,
            agent=clean_agent,
            branch_name=branch_name,
            path=wt_path,
            base_ref=base_ref,
        )

    def capture_patch_and_status(self, worktree_path: Path | str) -> Tuple[str, str]:
        wt = Path(worktree_path).absolute()
        if wt.parent != self.worktrees_dir or _is_link_or_reparse(wt):
            raise ValueError("Unassigned worktree")
        registry = self.repo_root / ".git" / "worktrees"
        status_proc = subprocess.run(
            git_command(wt, "status", "--porcelain=v1", registry=registry),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
            cwd=str(wt),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        subprocess.run(
            git_command(wt, "add", "-A", registry=registry),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
            cwd=str(wt),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._unstage_new_secrets(wt, registry)
        diff_proc = subprocess.run(
            git_command(wt, "diff", "--cached", "--binary", "HEAD", registry=registry),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
            cwd=str(wt),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return diff_proc.stdout, status_proc.stdout

    def _unstage_new_secrets(self, wt: Path, registry: Path) -> None:
        """Keep newly created key and environment files out of the patch, even if nothing ignores them."""
        added = subprocess.run(
            git_command(wt, "diff", "--cached", "--name-only", "--no-renames", "--diff-filter=A", "-z", "HEAD",
                        registry=registry),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30, cwd=str(wt), check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ).stdout.split("\0")
        secrets_found = [name for name in added if name and is_secret_file_name(name)]
        if not secrets_found:
            return
        logging.getLogger(__name__).warning("left out of the patch: %s", ", ".join(secrets_found))
        subprocess.run(
            git_command(wt, "reset", "-q", "HEAD", "--", *secrets_found, registry=registry),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30, cwd=str(wt), check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def capture_diff_artifact(self, worktree: IsolatedWorktree) -> dict[str, str]:
        wt = worktree.path.absolute()
        diff_stdout, status_stdout = self.capture_patch_and_status(wt)
        return {
            "patch": diff_stdout,
            "status": status_stdout,
            "branch": worktree.branch_name,
            "task_id": worktree.task_id,
        }

    def cleanup_worktree(self, worktree: Any, delete_branch: bool = True) -> None:
        if isinstance(worktree, IsolatedWorktree):
            wt = worktree.path.absolute()
            branch = worktree.branch_name
        elif isinstance(worktree, WorktreeInfo):
            wt = Path(worktree.worktree_path).absolute()
            branch = worktree.branch
        elif isinstance(worktree, (str, Path)):
            wt = Path(worktree).absolute()
            branch = None
        else:
            return

        if wt.parent != self.worktrees_dir or _is_link_or_reparse(wt):
            raise PermissionError(f"Refusing to remove directory outside {self.worktrees_dir}: {wt}")

        linked_gitdir(wt, self.repo_root / ".git" / "worktrees")
        subprocess.run(
            git_command(self.repo_root, "worktree", "remove", "--force", str(wt)),
            env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
            cwd=str(self.repo_root),
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if wt.exists():
            shutil.rmtree(wt, ignore_errors=True)
        if delete_branch and branch:
            subprocess.run(
                git_command(self.repo_root, "branch", "-D", branch),
                env=git_env(), stdin=subprocess.DEVNULL, timeout=30,
                cwd=str(self.repo_root),
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
