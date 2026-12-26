"""Opt-in Windows AppContainer for one disposable .worktrees directory.

Only the operator provisions a new empty directory. Never change ACLs on the
existing checkout, profile, package installation or a caller-supplied tree.
"""
from __future__ import annotations

import argparse
import ctypes as ct
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any


class _SidAttributes(ct.Structure):
    _fields_ = [("sid", ct.c_void_p), ("attributes", ct.c_uint32)]


class _Capabilities(ct.Structure):
    _fields_ = [("sid", ct.c_void_p), ("capabilities", ct.POINTER(_SidAttributes)),
                ("count", ct.c_uint32), ("reserved", ct.c_uint32)]


def _win() -> None:
    if sys.platform != "win32":
        raise PermissionError("AppContainer requires Windows 10/11")


def _api(dll: str, name: str, ret: Any, *args: Any) -> Any:
    _win()
    fn = getattr(ct.WinDLL(dll, use_last_error=True), name)
    fn.argtypes = list(args)
    fn.restype = ret
    return fn


def _profile_sid(name: str, *, create: bool = False) -> str:
    ptr, text, word = ct.c_void_p, ct.c_wchar_p, ct.c_uint32
    sid = ptr()
    if create:
        hr = _api("userenv", "CreateAppContainerProfile", word, text, text, text, ptr, word, ptr)(
            name, name, name, None, 0, ct.byref(sid))
    else:
        hr = _api("userenv", "DeriveAppContainerSidFromAppContainerName", word, text, ptr)(
            name, ct.byref(sid))
    if hr or not sid:
        raise OSError(f"AppContainer SID unavailable: HRESULT {hr:#x}")
    try:
        result = text()
        if not _api("advapi32", "ConvertSidToStringSidW", ct.c_int, ptr, ptr)(sid, ct.byref(result)):
            raise ct.WinError(ct.get_last_error())
        try:
            return str(result.value)
        finally:
            _api("kernel32", "LocalFree", ptr, ptr)(result)
    finally:
        _api("advapi32", "FreeSid", ptr, ptr)(sid)


def _sid_bytes(value: str) -> Any:
    ptr = ct.c_void_p
    sid = ptr()
    if not _api("advapi32", "ConvertStringSidToSidW", ct.c_int, ct.c_wchar_p, ptr)(value, ct.byref(sid)):
        raise ct.WinError(ct.get_last_error())
    try:
        size = _api("advapi32", "GetLengthSid", ct.c_uint32, ptr)(sid)
        if not 8 <= size <= 68:
            raise OSError("Invalid SID size")
        return ct.create_string_buffer(ct.string_at(sid, size))
    finally:
        _api("kernel32", "LocalFree", ptr, ptr)(sid)


@dataclass(frozen=True)
class Container:
    root: Path
    name: str
    profile: str
    internet: bool
    protected: tuple[str, ...] = ()

    def attribute(self) -> _Capabilities:
        sid = _sid_bytes(_profile_sid(self.name))
        value = _Capabilities()
        value.sid = ct.cast(sid, ct.c_void_p)
        keep = [sid]
        if self.internet:
            net = _sid_bytes("S-1-15-3-1")  # internetClient only
            caps = (_SidAttributes * 1)(_SidAttributes(ct.cast(net, ct.c_void_p), 4))
            value.capabilities, value.count = caps, 1
            keep.extend((net, caps))
        setattr(value, "_buffers", keep)
        return value

    def verify_and_resume(self, process: int, thread: int) -> None:
        # Validate the actual child token before its first instruction.
        ptr, word = ct.c_void_p, ct.c_uint32
        token = ptr()
        if not _api("advapi32", "OpenProcessToken", ct.c_int, ptr, word, ptr)(
                process, 8, ct.byref(token)):
            raise ct.WinError(ct.get_last_error())
        try:
            query = _api("advapi32", "GetTokenInformation", ct.c_int, ptr, word, ptr, word, ptr)
            flag, size = word(), word()
            info = ct.create_string_buffer(128)
            if (not query(token, 29, ct.byref(flag), 4, ct.byref(size)) or flag.value != 1
                    or not query(token, 31, info, ct.sizeof(info), ct.byref(size))):
                raise PermissionError("AppContainer token not verified")
            sid = ptr.from_buffer(info).value
            expected = _sid_bytes(_profile_sid(self.name))
            if not sid or not _api("advapi32", "EqualSid", ct.c_int, ptr, ptr)(sid, expected):
                raise PermissionError("Wrong AppContainer SID")
        finally:
            _api("kernel32", "CloseHandle", ct.c_int, ptr)(token)
        if _api("kernel32", "ResumeThread", word, ptr)(thread) != 1:
            raise OSError("AppContainer thread did not resume")

    def environment(self, executable: Path) -> dict[str, str]:
        system = Path(os.environ["SystemRoot"])
        home = str(self.root / ".worker")
        return {
            "SystemRoot": str(system), "WINDIR": str(system),
            "PATH": os.pathsep.join(map(str, (executable.parent, system / "System32", system))),
            "HOME": home, "USERPROFILE": home, "TEMP": home, "TMP": home,
            "APPDATA": home, "LOCALAPPDATA": home, "PYTHONUTF8": "1",
            "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
            "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never",
            "MESH_ROLE": "worker", "MESH_LEAF": "1", "ROUTER_V6_DELEGATION_DEPTH": "1",
        }


def _path(root: Path, *, exists: bool) -> Path:
    root = root.absolute()
    if (root.parent.name != ".worktrees" or root.parent.resolve(strict=True) != root.parent
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}", root.name)
            or str(root).startswith("\\\\")):
        raise PermissionError("Use a local, direct .worktrees/<new-name> directory")
    for item in (root if exists else root.parent, *root.parents):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise PermissionError("No linked or reparse directories")
    return root


def _manifest(root: Path) -> Path:
    return root.with_name(f".mesh22-{root.name}.json")


def _protected_paths(root: Path, values: list[str]) -> tuple[str, ...]:
    if not isinstance(values, list) or len(values) > 24:
        raise ValueError("Invalid protected path inventory")
    for value in values:
        path = Path(value)
        if (not path.is_absolute() or value.startswith("\\\\") or path.is_relative_to(root)
                or path.resolve(strict=True) != path or not (path.is_dir() or path.is_file())):
            raise PermissionError("Expected an existing local protected path outside the task")
    return tuple(values)


def load(root: Path, profile: str) -> Container:
    _win()
    root = _path(root, exists=True)
    file = _manifest(root)
    if file.resolve(strict=True) != file or not file.is_file():
        raise PermissionError("Invalid container manifest")
    home = root / ".worker"
    if (home.resolve(strict=True) != home or not home.is_dir()
            or getattr(home.lstat(), "st_file_attributes", 0) & 0x400):
        raise PermissionError("Invalid container home")
    data = json.loads(file.read_text(encoding="utf-8"))
    if (data.get("root") != str(root) or data.get("profile") != profile
            or not re.fullmatch(r"Mesh22\.[a-f0-9]{32}", data["name"])
            or type(data.get("internet")) is not bool or (profile == "pytest" and data["internet"])
            or os.path.lexists(root / ".git")):
        raise PermissionError("Container binding mismatch or Git metadata present")
    return Container(root, data["name"], profile, data["internet"], _protected_paths(root, data["protected"]))


def provision(root: Path, profile: str, internet: bool = False, *, protected: tuple[str, ...] = ()) -> Container:
    _win()
    root = _path(root, exists=False)
    if ((profile == "pytest" and internet) or not re.fullmatch(r"pytest|[a-z0-9_]+_acp", profile)
            or os.path.lexists(_manifest(root))):
        raise ValueError("Invalid profile, internet mode or existing manifest")
    _protected_paths(root, list(protected))
    root.mkdir(exist_ok=False)
    name = "Mesh22." + secrets.token_hex(16)
    sid = _profile_sid(name, create=True)
    icacls = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
    try:
        (root / ".worker").mkdir()
        for option, grant in [("/setintegritylevel", "(OI)(CI)L"), ("/grant", f"*{sid}:(OI)(CI)M")]:
            subprocess.run([str(icacls), str(root), option, grant], check=True, cwd=icacls.parent,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        with _manifest(root).open("x", encoding="utf-8") as file:
            json.dump(dict(root=str(root), profile=profile, name=name, internet=internet, protected=protected), file)
    except BaseException:
        _delete_profile(name)
        raise
    return load(root, profile)


def _delete_profile(name: str) -> None:
    hr = _api("userenv", "DeleteAppContainerProfile", ct.c_uint32, ct.c_wchar_p)(name)
    if hr:
        raise OSError(f"AppContainer delete failed: HRESULT {hr:#x}")


def image(path: str, box: Container) -> Path:
    exe = Path(path)
    if not exe.is_absolute() or exe.suffix.lower() != ".exe":
        raise PermissionError("Container needs an absolute, trusted .exe")
    exe = exe.resolve(strict=True)
    if not exe.is_file() or exe.is_relative_to(box.root.parent):
        raise PermissionError("Worker executable must be outside all task directories")
    return exe


_PROBE = """
import ctypes as c, pathlib, sys
k = c.WinDLL('kernel32', use_last_error=True)
a = c.WinDLL('advapi32', use_last_error=True)
t = c.c_void_p()
v = c.c_uint32()
n = c.c_uint32()
if not a.OpenProcessToken(c.c_void_p(-1), 8, c.byref(t)): sys.exit(41)
if not a.GetTokenInformation(t, 29, c.byref(v), 4, c.byref(n)) or v.value != 1: sys.exit(42)
k.CloseHandle(t)
create = k.CreateFileW
ptr, word = c.c_void_p, c.c_uint32
create.argtypes = [c.c_wchar_p, word, word, ptr, word, word, ptr]
create.restype = ptr
for index, path in enumerate([sys.argv[1], *sys.argv[3:]]):
    for access in (1, 2, 4, 0x40, 0x10000, 0x40000, 0x80000):
        h = create(path, access, 7, None, 3, 0x02000000, None)
        if h != ptr(-1).value:
            k.CloseHandle(ptr(h))
            sys.exit(50 + index)
        if c.get_last_error() != 5:
            sys.exit(80 + index)
d = pathlib.Path('.worker') / sys.argv[2]
with d.open('x') as f: f.write('ok')
d.unlink()
"""


def run(box: Container, python: str, *, probe: bool, timeout: float, report: bool = True) -> int:
    from .windows_job import WindowsJob

    if not math.isfinite(timeout) or not 0 < timeout <= 3600 or (not probe and box.profile != "pytest"):
        raise ValueError("Expected bounded timeout and dedicated pytest profile")
    exe = image(python, box)
    with tempfile.TemporaryDirectory() as work, WindowsJob() as job:
        private = Path(work).resolve()
        if private.is_relative_to(box.root):
            raise PermissionError("Operator TEMP must be outside container")
        sentinel = private / "operator-only"
        sentinel.write_bytes(b"synthetic")
        (private / "input").write_bytes(b"")
        args = (["-S", "-c", _PROBE, str(sentinel), secrets.token_hex(8), *box.protected] if probe
                else ["-m", "pytest", "-q"])
        with job.spawn([str(exe), "-I", *args], cwd=box.root, env=box.environment(exe),
                       appcontainer=box, stdin_path=private / "input",
                       stdout_path=private / "stdout", stderr_path=private / "stderr") as child:
            try:
                code = int(child.wait(timeout))
            except TimeoutError:
                code = 124
            finally:
                job.terminate(125)
                until = time.monotonic() + 3
                while job.active_count() and time.monotonic() < until:
                    time.sleep(0.03)
                if job.active_count():
                    raise RuntimeError("STOP_UNKNOWN")
        if report:
            print(json.dumps({"mode": "probe" if probe else "pytest", "exit_code": code,
                              "complete_tree": True, "cleanup_state": "verified"}))
        return code


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init", "probe", "test", "retire"])
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--profile", default="pytest")
    parser.add_argument("--internet", action="store_true")
    parser.add_argument("--protect", action="append", default=[], help="init only, require denied access")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--timeout", type=float, default=120)
    args = parser.parse_args()
    if args.action == "init":
        provision(args.workspace, args.profile, args.internet, protected=tuple(args.protect))
        return
    if args.protect or args.internet:
        parser.error("--protect and --internet are bound at init only")
    box = load(args.workspace, args.profile)
    if args.action == "retire":
        _delete_profile(box.name)
        _manifest(box.root).unlink()
        return
    rc = run(box, args.python, probe=True, timeout=15)
    if not rc and args.action == "test":
        rc = run(box, args.python, probe=False, timeout=args.timeout)
    raise SystemExit(rc)


if __name__ == "__main__":
    main()
