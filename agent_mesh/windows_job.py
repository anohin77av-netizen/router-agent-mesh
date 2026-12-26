"""Win32 atomic Job containment and process observation.

Processes launched in a WindowsJob are atomically enrolled at creation via
STARTUPINFOEXW and PROC_THREAD_ATTRIBUTE_JOB_LIST. No post-Popen enrollment gap,
no breakaway, and KILL_ON_JOB_CLOSE guarantees complete tree teardown.
Win32 declarations follow the installed Windows SDK and primary documentation:
https://learn.microsoft.com/windows/win32/procthread/job-objects
https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
"""

from __future__ import annotations

import ctypes
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from agent_mesh.windows_sandbox_boundary import WindowsJobResourceLimits

try:
    from .process_control import (
        BOOL,
        DWORD,
        FILETIME,
        HANDLE,
        OwnedProcess,
        ProcessIdentity,
        UnsupportedPlatformError,
        Win32CallError,
        WindowsProcessApi,
    )
except ImportError:
    from agent_mesh.process_control import (
        BOOL,
        DWORD,
        FILETIME,
        HANDLE,
        OwnedProcess,
        ProcessIdentity,
        UnsupportedPlatformError,
        Win32CallError,
        WindowsProcessApi,
    )

SIZE_T = ctypes.c_size_t
ULONGLONG = ctypes.c_uint64
LARGE_INTEGER = ctypes.c_int64
WORD = ctypes.c_uint16

PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

JobObjectBasicAccountingInformation = 1
JobObjectExtendedLimitInformation = 9

JOB_OBJECT_QUERY = 0x0004
JOB_OBJECT_QUERY_LIMITED_INFORMATION = 0x0004

STARTF_USESTDHANDLES = 0x00000100

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
CREATE_ALWAYS = 2
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
DUPLICATE_SAME_ACCESS = 0x00000002

STD_INPUT_HANDLE = 0xFFFFFFF6   # -10
STD_OUTPUT_HANDLE = 0xFFFFFFF5  # -11
STD_ERROR_HANDLE = 0xFFFFFFF4   # -12

ERROR_FILE_NOT_FOUND = 2
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ALREADY_EXISTS = 183
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _is_invalid_handle(val: int | None) -> bool:
    return val in (None, 0, -1, INVALID_HANDLE_VALUE)


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ULONGLONG),
        ("WriteOperationCount", ULONGLONG),
        ("OtherOperationCount", ULONGLONG),
        ("ReadTransferCount", ULONGLONG),
        ("WriteTransferCount", ULONGLONG),
        ("OtherTransferCount", ULONGLONG),
    ]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", LARGE_INTEGER),
        ("TotalKernelTime", LARGE_INTEGER),
        ("ThisPeriodTotalUserTime", LARGE_INTEGER),
        ("ThisPeriodTotalKernelTime", LARGE_INTEGER),
        ("TotalPageFaultCount", DWORD),
        ("TotalProcesses", DWORD),
        ("ActiveProcesses", DWORD),
        ("TotalTerminatedProcesses", DWORD),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", LARGE_INTEGER),
        ("PerJobUserTimeLimit", LARGE_INTEGER),
        ("LimitFlags", DWORD),
        ("MinimumWorkingSetSize", SIZE_T),
        ("MaximumWorkingSetSize", SIZE_T),
        ("ActiveProcessLimit", DWORD),
        ("Affinity", SIZE_T),
        ("PriorityClass", DWORD),
        ("SchedulingClass", DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", SIZE_T),
        ("JobMemoryLimit", SIZE_T),
        ("PeakProcessMemoryLimit", SIZE_T),
        ("PeakJobMemoryLimit", SIZE_T),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", DWORD),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", DWORD),
        ("dwY", DWORD),
        ("dwXSize", DWORD),
        ("dwYSize", DWORD),
        ("dwXCountChars", DWORD),
        ("dwYCountChars", DWORD),
        ("dwFillAttribute", DWORD),
        ("dwFlags", DWORD),
        ("wShowWindow", WORD),
        ("cbReserved2", WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", HANDLE),
        ("hStdOutput", HANDLE),
        ("hStdError", HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", STARTUPINFOW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", HANDLE),
        ("hThread", HANDLE),
        ("dwProcessId", DWORD),
        ("dwThreadId", DWORD),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", BOOL),
    ]


class WindowsJobApi:
    """Typed Win32 binding for Job Objects, extended attributes, and processes."""

    def __init__(self, *, _kernel: Any = None, _get_error: Callable[[], int] | None = None, _set_error: Callable[[int], None] | None = None) -> None:
        if _kernel is None:
            if os.name != "nt":
                raise UnsupportedPlatformError("Windows Job objects require Windows")
            _kernel = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)
        self.kernel = _kernel
        self._get_error: Callable[[], int] = _get_error or getattr(ctypes, "get_last_error", None) or (lambda: 0)
        self._set_error = _set_error or getattr(ctypes, "set_last_error", lambda _code: None)

        self._bind("CreateJobObjectW", HANDLE, [ctypes.c_void_p, ctypes.c_wchar_p])
        self._bind("OpenJobObjectW", HANDLE, [DWORD, BOOL, ctypes.c_wchar_p])
        self._bind("SetInformationJobObject", BOOL, [HANDLE, DWORD, ctypes.c_void_p, DWORD])
        self._bind("QueryInformationJobObject", BOOL, [HANDLE, DWORD, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD)])
        self._bind("TerminateJobObject", BOOL, [HANDLE, DWORD])
        self._bind("AssignProcessToJobObject", BOOL, [HANDLE, HANDLE])
        self._bind("InitializeProcThreadAttributeList", BOOL, [ctypes.c_void_p, DWORD, DWORD, ctypes.POINTER(SIZE_T)])
        self._bind("UpdateProcThreadAttribute", BOOL, [ctypes.c_void_p, DWORD, SIZE_T, ctypes.c_void_p, SIZE_T, ctypes.c_void_p, ctypes.POINTER(SIZE_T)])
        self._bind("DeleteProcThreadAttributeList", None, [ctypes.c_void_p])
        self._bind("CreateProcessW", BOOL, [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p, BOOL, DWORD, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p])
        self._bind("CloseHandle", BOOL, [HANDLE])
        self._bind("CreateFileW", HANDLE, [ctypes.c_wchar_p, DWORD, DWORD, ctypes.c_void_p, DWORD, DWORD, HANDLE])
        self._bind("DuplicateHandle", BOOL, [HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), DWORD, BOOL, DWORD])
        self._bind("GetCurrentProcess", HANDLE, [])
        self._bind("GetStdHandle", HANDLE, [DWORD])
        self._bind("GetProcessTimes", BOOL, [HANDLE, *([ctypes.POINTER(FILETIME)] * 4)])

    def _bind(self, name: str, restype: Any, argtypes: list[Any]) -> Any:
        function = getattr(self.kernel, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    def get_error(self) -> int:
        return int(self._get_error())

    def _raise(self, operation: str) -> None:
        raise Win32CallError(operation, self.get_error())

    def create_job_object(self, name: str | None = None) -> int:
        try:
            getattr(ctypes, "windll").kernel32.SetLastError(0)
        except Exception:
            pass
        handle = self.kernel.CreateJobObjectW(None, name)
        err = self.get_error()
        if not handle:
            self._raise("CreateJobObjectW")
        raw_val = handle if isinstance(handle, int) else (handle.value if handle is not None else 0)
        if name is not None and err == ERROR_ALREADY_EXISTS:
            self.close_handle(int(raw_val))
            raise Win32CallError("CreateJobObjectW (already exists)", ERROR_ALREADY_EXISTS)
        return int(raw_val)

    def set_kill_on_job_close(self, handle: int) -> None:
        self.set_job_limits(handle, None)

    def set_job_limits(self, handle: int, limits: WindowsJobResourceLimits | None = None) -> None:
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if limits is not None:
            if limits.active_process_limit is not None:
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                info.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit
            if limits.job_memory_limit_bytes is not None:
                if limits.job_memory_limit_bytes > SIZE_T(-1).value:
                    raise ValueError("Memory limit exceeds SIZE_T")
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
                info.JobMemoryLimit = limits.job_memory_limit_bytes
            if limits.die_on_unhandled_exception:
                flags |= JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        info.BasicLimitInformation.LimitFlags = flags
        if not self.kernel.SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        ):
            self._raise("SetInformationJobObject")

    def query_active_processes(self, handle: int) -> int:
        acct = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        ret_len = DWORD()
        if not self.kernel.QueryInformationJobObject(
            handle,
            JobObjectBasicAccountingInformation,
            ctypes.byref(acct),
            ctypes.sizeof(acct),
            ctypes.byref(ret_len),
        ):
            self._raise("QueryInformationJobObject")
        return int(acct.ActiveProcesses)

    def terminate_job(self, handle: int, exit_code: int) -> None:
        if not self.kernel.TerminateJobObject(handle, exit_code):
            self._raise("TerminateJobObject")

    def assign_process_to_job(self, job_handle: int, process_handle: int) -> None:
        if not self.kernel.AssignProcessToJobObject(job_handle, process_handle):
            self._raise("AssignProcessToJobObject")

    def open_job_object(self, desired_access: int, inherit_handle: bool, name: str) -> int:
        handle = self.kernel.OpenJobObjectW(desired_access, inherit_handle, name)
        if not handle:
            self._raise("OpenJobObjectW")
        raw_val = handle if isinstance(handle, int) else (handle.value if handle is not None else 0)
        return int(raw_val)

    def close_handle(self, handle: int) -> None:
        if not self.kernel.CloseHandle(handle):
            self._raise("CloseHandle")

    def create_file_write(self, path: str) -> int:
        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = None
        sa.bInheritHandle = 1
        handle = self.kernel.CreateFileW(
            path,
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ctypes.byref(sa),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        raw_val = handle if isinstance(handle, int) else (handle.value if handle is not None else 0)
        if _is_invalid_handle(raw_val):
            self._raise("CreateFileW")
        return int(raw_val)

    def create_file_read(self, path: str) -> int:
        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = None
        sa.bInheritHandle = 1
        handle = self.kernel.CreateFileW(
            path,
            GENERIC_READ,
            FILE_SHARE_READ,
            ctypes.byref(sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        raw_val = handle if isinstance(handle, int) else (handle.value if handle is not None else 0)
        if _is_invalid_handle(raw_val):
            self._raise("CreateFileW")
        return int(raw_val)

    def duplicate_handle(self, handle: int) -> int:
        cur_proc = self.kernel.GetCurrentProcess()
        dup = HANDLE()
        if not self.kernel.DuplicateHandle(
            cur_proc,
            handle,
            cur_proc,
            ctypes.byref(dup),
            0,
            True,
            DUPLICATE_SAME_ACCESS,
        ):
            self._raise("DuplicateHandle")
        raw_val = dup.value if dup.value is not None else 0
        return int(raw_val)

    def get_std_handle(self, n_std_handle: int) -> int:
        handle = self.kernel.GetStdHandle(n_std_handle)
        raw_val = handle if isinstance(handle, int) else (handle.value if handle is not None else 0)
        if _is_invalid_handle(raw_val):
            return 0
        return int(raw_val)

    def creation_time(self, handle: int) -> int:
        created, exited, kernel_time, user_time = (FILETIME() for _ in range(4))
        if not self.kernel.GetProcessTimes(
            handle,
            ctypes.byref(created),
            ctypes.byref(exited),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        ):
            self._raise("GetProcessTimes")
        return (int(created.dwHighDateTime) << 32) | int(created.dwLowDateTime)

    def create_job_attribute_list(
        self, job_handle: int, inherited: tuple[int, ...] = (), *, security: Any = None
    ) -> ctypes.Array[ctypes.c_char]:
        unique_handles = tuple(dict.fromkeys(h for h in inherited if not _is_invalid_handle(h)))
        count = (2 if unique_handles else 1) + int(security is not None)
        size = SIZE_T(0)
        self.kernel.InitializeProcThreadAttributeList(None, count, 0, ctypes.byref(size))
        err = self.get_error()
        if err != ERROR_INSUFFICIENT_BUFFER and size.value == 0:
            self._raise("InitializeProcThreadAttributeList (query size)")

        attr_buf = ctypes.create_string_buffer(size.value)
        if not self.kernel.InitializeProcThreadAttributeList(attr_buf, count, 0, ctypes.byref(size)):
            self._raise("InitializeProcThreadAttributeList")

        attributes = [(PROC_THREAD_ATTRIBUTE_JOB_LIST, (HANDLE * 1)(job_handle))]
        if unique_handles:
            attributes.append(
                (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, (HANDLE * len(unique_handles))(*unique_handles))
            )
        if security is not None:
            attributes.append((0x00020009, security))  # PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
        setattr(attr_buf, "_values", attributes)
        try:
            for attribute, value in attributes:
                if not self.kernel.UpdateProcThreadAttribute(
                    attr_buf, 0, attribute, ctypes.byref(value) if attribute == 0x00020009 else value,
                    ctypes.sizeof(value), None, None
                ):
                    self._raise("UpdateProcThreadAttribute")
        except Exception:
            self.delete_proc_thread_attribute_list(attr_buf)
            raise
        return attr_buf

    def delete_proc_thread_attribute_list(self, attr_buf: Any) -> None:
        self.kernel.DeleteProcThreadAttributeList(attr_buf)

    def create_process(
        self,
        app_name: str | None,
        cmdline: Any,
        proc_attr: Any,
        thread_attr: Any,
        inherit_handles: bool,
        creation_flags: int,
        env: Any,
        cwd: str | None,
        startup_info: Any,
        proc_info: Any,
    ) -> bool:
        return bool(
            self.kernel.CreateProcessW(
                app_name,
                cmdline,
                proc_attr,
                thread_attr,
                inherit_handles,
                creation_flags,
                env,
                cwd,
                startup_info,
                proc_info,
            )
        )


@dataclass(frozen=True)
class JobObservation:
    name: str
    active_count: int | None
    confirmed_empty: bool
    reason: str | None = None


def inspect_named_job(
    name: str,
    *,
    guardian_exited: bool = False,
    _api: WindowsJobApi | None = None,
) -> JobObservation:
    """Inspect named Job object post-mortem.

    No observer handle may be held while the guardian is running. Only after the
    guardian has exited can this check verify if the Job has collapsed.
    """
    if not guardian_exited:
        return JobObservation(
            name=name,
            active_count=None,
            confirmed_empty=False,
            reason="guardian not confirmed dead; observer cannot hold open job handle",
        )

    api = _api or WindowsJobApi()
    handle: int | None = None
    try:
        handle = api.open_job_object(JOB_OBJECT_QUERY, False, name)
    except Win32CallError as err:
        if err.winerror == ERROR_FILE_NOT_FOUND:
            return JobObservation(
                name=name,
                active_count=0,
                confirmed_empty=True,
                reason="job object no longer exists (all handles closed)",
            )
        return JobObservation(
            name=name,
            active_count=None,
            confirmed_empty=False,
            reason=str(err),
        )
    except Exception as err:
        return JobObservation(
            name=name,
            active_count=None,
            confirmed_empty=False,
            reason=str(err),
        )

    try:
        count = api.query_active_processes(handle)
        if count == 0:
            return JobObservation(
                name=name,
                active_count=0,
                confirmed_empty=True,
                reason="job object is empty",
            )
        return JobObservation(
            name=name,
            active_count=count,
            confirmed_empty=False,
            reason=f"job object contains {count} active process(es)",
        )
    except Exception as err:
        return JobObservation(
            name=name,
            active_count=None,
            confirmed_empty=False,
            reason=str(err),
        )
    finally:
        try:
            api.close_handle(handle)
        except Exception:
            pass


class WindowsJob:
    """Atomic Win32 Job containment wrapper."""

    def __init__(
        self,
        name: str | None = None,
        *,
        limits: WindowsJobResourceLimits | None = None,
        _api: WindowsJobApi | None = None,
        _process_api: WindowsProcessApi | None = None,
    ):
        self.name = name
        self._api = _api or WindowsJobApi()
        self._process_api = _process_api
        self._handle: int | None = self._api.create_job_object(name)
        try:
            if limits is None:
                self._api.set_kill_on_job_close(self._handle)
            else:
                self._api.set_job_limits(self._handle, limits)
        except Exception:
            try:
                self._api.close_handle(self._handle)
            except Exception:
                pass
            self._handle = None
            raise

    @property
    def handle(self) -> int:
        if self._handle is None:
            raise RuntimeError("Job handle is closed")
        return self._handle

    @property
    def closed(self) -> bool:
        return self._handle is None

    def active_count(self) -> int:
        return self._api.query_active_processes(self.handle)

    def terminate(self, exit_code: int = 1) -> None:
        if type(exit_code) is not int or not 0 <= exit_code <= 0xFFFFFFFF:
            raise ValueError("exit code must be a DWORD")
        self._api.terminate_job(self.handle, exit_code)

    def assign_process(self, process_handle: int) -> None:
        self._api.assign_process_to_job(self.handle, process_handle)

    def close(self) -> None:
        if self._handle is not None:
            handle = self._handle
            self._api.close_handle(handle)
            self._handle = None

    def __enter__(self) -> WindowsJob:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def spawn(
        self,
        argv: list[str],
        *,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        stdout_path: Path | None = None,
        stderr_path: Path | None = None,
        stdin_path: Path | None = None,
        stdin_handle: int | None = None,
        stdout_handle: int | None = None,
        stderr_handle: int | None = None,
        appcontainer: Any = None,
    ) -> OwnedProcess:
        if self._handle is None:
            raise RuntimeError("Job handle is closed")
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and "\0" not in x for x in argv):
            raise ValueError("argv must be a non-empty list of strings without NUL bytes")

        if env is not None and any("\0" in key or "\0" in value for key, value in env.items()):
            raise ValueError("environment keys and values must not contain NUL bytes")

        owned_handles: dict[int, None] = {}
        duplicates: dict[int, int] = {}
        output_files: dict[Path, int] = {}
        attr_buf: Any = None
        process_handle: int | None = None
        thread_handle: int | None = None

        def duplicate(handle: int) -> int:
            if handle not in duplicates:
                duplicates[handle] = self._api.duplicate_handle(handle)
                owned_handles[duplicates[handle]] = None
            return duplicates[handle]

        def resolve_stdio(handle: int | None, path: Path | None, std_id: int) -> int:
            if handle is not None:
                return duplicate(handle)

            read = std_id == STD_INPUT_HANDLE
            open_file = self._api.create_file_read if read else self._api.create_file_write
            if path is not None:
                resolved = Path(path).resolve()
                if not read:
                    if resolved in output_files:
                        return output_files[resolved]
                    resolved.parent.mkdir(parents=True, exist_ok=True)
                handle = open_file(str(resolved))
                if not read:
                    output_files[resolved] = handle
            else:
                parent_handle = self._api.get_std_handle(std_id)
                if not _is_invalid_handle(parent_handle):
                    try:
                        return duplicate(parent_handle)
                    except Win32CallError:
                        pass
                handle = open_file("NUL")
            owned_handles[handle] = None
            return handle

        try:
            si = STARTUPINFOEXW()
            si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
            si.StartupInfo.hStdInput = resolve_stdio(stdin_handle, stdin_path, STD_INPUT_HANDLE)
            si.StartupInfo.hStdOutput = resolve_stdio(stdout_handle, stdout_path, STD_OUTPUT_HANDLE)
            si.StartupInfo.hStdError = resolve_stdio(stderr_handle, stderr_path, STD_ERROR_HANDLE)
            unique_handles = tuple(owned_handles)
            if appcontainer is None:
                attr_buf = self._api.create_job_attribute_list(self._handle, unique_handles)
            else:
                from .windows_worker import image
                if cwd is None or Path(cwd).resolve() != appcontainer.root:
                    raise PermissionError("Container cwd mismatch")
                executable = image(argv[0], appcontainer)
                argv = [str(executable), *argv[1:]]
                env = appcontainer.environment(executable)
                attr_buf = self._api.create_job_attribute_list(
                    self._handle, unique_handles, security=appcontainer.attribute(),
                )
            si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)

            # 4. Environment
            creation_flags = EXTENDED_STARTUPINFO_PRESENT
            if appcontainer is not None:
                creation_flags |= 0x4  # CREATE_SUSPENDED
            if env is not None:
                creation_flags |= CREATE_UNICODE_ENVIRONMENT
                if not env:
                    env_buf = ctypes.create_unicode_buffer("\0\0")
                else:
                    items = sorted(env.items(), key=lambda item: item[0].upper())
                    block = "".join(f"{k}={v}\0" for k, v in items) + "\0"
                    env_buf = ctypes.create_unicode_buffer(block)
            else:
                env_buf = None

            # 5. Command line and working directory
            cmdline = subprocess.list2cmdline(argv)
            cmd_buf = ctypes.create_unicode_buffer(cmdline)
            cwd_str = str(Path(cwd).resolve()) if cwd is not None else None

            pi = PROCESS_INFORMATION()
            success = self._api.create_process(
                argv[0] if appcontainer is not None else None,
                cmd_buf,
                None,
                None,
                bool(unique_handles),
                creation_flags,
                env_buf,
                cwd_str,
                ctypes.byref(si),
                ctypes.byref(pi),
            )
            if not success:
                raise Win32CallError("CreateProcessW", self._api.get_error())

            process_handle = int(pi.hProcess)
            thread_handle = int(pi.hThread)

            if appcontainer is not None:
                try:
                    appcontainer.verify_and_resume(process_handle, thread_handle)
                except BaseException:
                    self.terminate(125)
                    raise
            # Close thread handle immediately as per specification
            self._api.close_handle(thread_handle)
            thread_handle = None

            # 6. Verify creation identity
            creation_time = self._api.creation_time(process_handle)
            identity = ProcessIdentity(int(pi.dwProcessId), creation_time)
            if not identity.valid:
                raise RuntimeError(f"Spawned process returned invalid identity: {identity}")

            proc = OwnedProcess(
                process_handle,
                identity,
                can_terminate=True,
                _api=self._process_api,
            )
            # proc now owns process_handle
            process_handle = None
            return proc

        finally:
            if attr_buf is not None:
                try:
                    self._api.delete_proc_thread_attribute_list(attr_buf)
                except Exception:
                    pass
            for handle in owned_handles:
                try:
                    self._api.close_handle(handle)
                except Exception:
                    pass
            if thread_handle is not None:
                try:
                    self._api.close_handle(thread_handle)
                except Exception:
                    pass
            if process_handle is not None:
                try:
                    self._api.close_handle(process_handle)
                except Exception:
                    pass
