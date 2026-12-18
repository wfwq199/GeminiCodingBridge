"""Bounded Windows process lifetime for the bridge's fixed worker commands."""

import _winapi
import ctypes as c
import msvcrt
import os
import subprocess
import tempfile
import time
import uuid
from contextlib import ExitStack
from ctypes import wintypes as w
from dataclasses import dataclass

from .winfs import bind, kernel
from .workspace import WorkspaceError


CPU_SECONDS = 3
MEMORY_BYTES = 256 * 1024 * 1024
ACTIVE_PROCESSES = 2  # Git for Windows may use cmd/git.exe to launch the real binary.
PIPE_NOWAIT = 0x1
PIPE_REJECT_REMOTE_CLIENTS = 0x8
ERROR_NO_DATA = 232
ERROR_PIPE_NOT_CONNECTED = 233
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
JOB_OBJECT_LIMIT_JOB_TIME = 0x4
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x8
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
TOKEN_ASSIGN_PRIMARY = 0x0001
TOKEN_DUPLICATE = 0x0002
TOKEN_QUERY = 0x0008
DISABLE_MAX_PRIVILEGE = 0x1
BUILTIN_ADMINISTRATORS_SID = 26
CLEANUP_SECONDS = 2
SYNCHRONIZE_PROCESS = 0x00100000
ERROR_INVALID_PARAMETER = 87


@dataclass(frozen=True)
class JobLimits:
    cpu_seconds: int
    memory_bytes: int
    max_processes: int


class JobRunError(Exception):
    def __init__(self, state, output=b""):
        self.state = state
        self.output = output
        super().__init__(state)


class BasicAccountingInformation(c.Structure):
    _fields_ = [
        ("total_user_time", c.c_int64), ("total_kernel_time", c.c_int64),
        ("period_user_time", c.c_int64), ("period_kernel_time", c.c_int64),
        ("page_faults", w.DWORD), ("total_processes", w.DWORD),
        ("active_processes", w.DWORD), ("terminated_processes", w.DWORD),
    ]


class ProcessIdList(c.Structure):
    _fields_ = [("assigned", w.DWORD), ("listed", w.DWORD), ("process_ids", c.c_size_t * 64)]


class BasicLimitInformation(c.Structure):
    _fields_ = [
        ("process_time", c.c_int64), ("job_time", c.c_int64), ("flags", w.DWORD),
        ("min_working_set", c.c_size_t), ("max_working_set", c.c_size_t),
        ("active_process_limit", w.DWORD), ("affinity", c.c_size_t),
        ("priority_class", w.DWORD), ("scheduling_class", w.DWORD),
    ]


class ExtendedLimitInformation(c.Structure):
    _fields_ = [
        ("basic", BasicLimitInformation), ("io_counters", c.c_uint64 * 6),
        ("process_memory", c.c_size_t), ("job_memory", c.c_size_t),
        ("peak_process_memory", c.c_size_t), ("peak_job_memory", c.c_size_t),
    ]


class StartupInfo(c.Structure):
    _fields_ = [
        ("size", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
        ("x", w.DWORD), ("y", w.DWORD), ("width", w.DWORD), ("height", w.DWORD),
        ("columns", w.DWORD), ("rows", w.DWORD), ("fill_attribute", w.DWORD),
        ("flags", w.DWORD), ("show_window", w.WORD), ("reserved_size", w.WORD),
        ("reserved_data", c.POINTER(w.BYTE)), ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE),
    ]


class StartupInfoEx(c.Structure):
    _fields_ = [("startup", StartupInfo), ("attributes", c.c_void_p)]


class ProcessInformation(c.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


class SidAndAttributes(c.Structure):
    _fields_ = [("sid", c.c_void_p), ("attributes", w.DWORD)]


advapi = c.WinDLL("advapi32", use_last_error=True)
_create_job = bind(kernel, "CreateJobObjectW", w.HANDLE, c.c_void_p, w.LPCWSTR)
_set_job_information = bind(kernel, "SetInformationJobObject", w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
_job_information = bind(kernel, "QueryInformationJobObject", w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD,
                        c.POINTER(w.DWORD))
_terminate_job = bind(kernel, "TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
_init_attributes = bind(kernel, "InitializeProcThreadAttributeList", w.BOOL, c.c_void_p, w.DWORD, w.DWORD,
                        c.POINTER(c.c_size_t))
_update_attribute = bind(kernel, "UpdateProcThreadAttribute", w.BOOL, c.c_void_p, w.DWORD, c.c_size_t,
                         c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p)
_delete_attributes = bind(kernel, "DeleteProcThreadAttributeList", None, c.c_void_p)
_open_token = bind(advapi, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, c.POINTER(w.HANDLE))
_well_known_sid = bind(advapi, "CreateWellKnownSid", w.BOOL, c.c_int, c.c_void_p, c.c_void_p, c.POINTER(w.DWORD))
_restrict_token = bind(advapi, "CreateRestrictedToken", w.BOOL, w.HANDLE, w.DWORD, w.DWORD,
                       c.POINTER(SidAndAttributes), w.DWORD, c.c_void_p, w.DWORD, c.c_void_p, c.POINTER(w.HANDLE))
_create_process = bind(advapi, "CreateProcessAsUserW", w.BOOL, w.HANDLE, w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p,
                       w.BOOL, w.DWORD, c.c_void_p, w.LPCWSTR, c.POINTER(StartupInfoEx),
                       c.POINTER(ProcessInformation))


def _require_success(result):
    if not result:
        raise c.WinError(c.get_last_error())


def _job(policy):
    job = _create_job(None, None)
    _require_success(job)
    limits = ExtendedLimitInformation()
    limits.basic.flags = (JOB_OBJECT_LIMIT_JOB_TIME | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                          JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY |
                          JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
    limits.basic.job_time = policy.cpu_seconds * 10_000_000
    limits.basic.active_process_limit = policy.max_processes
    limits.process_memory = policy.memory_bytes
    limits.job_memory = policy.memory_bytes
    if not _set_job_information(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, c.byref(limits), c.sizeof(limits)):
        error = c.get_last_error()
        _winapi.CloseHandle(job)
        raise c.WinError(error)
    return job


def _wide_buffer(value):
    # Buffer size is in UTF-16 code units on Windows. Environment blocks have embedded NULs.
    return c.create_unicode_buffer(value, len(value.encode("utf-16-le")) // 2 + 1)


def _worker_token():
    """Drop token privileges and make the Administrators SID deny-only, if present."""
    original = w.HANDLE()
    access = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY
    _require_success(_open_token(_winapi.GetCurrentProcess(), access, c.byref(original)))
    try:
        sid_buffer = c.create_string_buffer(68)  # SECURITY_MAX_SID_SIZE
        sid_size = w.DWORD(len(sid_buffer))
        _require_success(_well_known_sid(BUILTIN_ADMINISTRATORS_SID, None, sid_buffer, c.byref(sid_size)))
        disabled = SidAndAttributes(c.addressof(sid_buffer), 0)
        restricted = w.HANDLE()
        _require_success(_restrict_token(original, DISABLE_MAX_PRIVILEGE, 1, c.byref(disabled),
                                         0, None, 0, None, c.byref(restricted)))
        return restricted.value
    finally:
        _winapi.CloseHandle(original.value)


def _launch(command, cwd, env, job, handles):
    attribute_size = c.c_size_t()
    _init_attributes(None, 2, 0, c.byref(attribute_size))
    attributes = c.create_string_buffer(attribute_size.value)
    _require_success(_init_attributes(attributes, 2, 0, c.byref(attribute_size)))
    try:
        distinct_handles = tuple(dict.fromkeys(handles))
        handle_list = (w.HANDLE * len(distinct_handles))(*distinct_handles)
        job_list = (w.HANDLE * 1)(job)
        for attribute, values in ((PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handle_list),
                                  (PROC_THREAD_ATTRIBUTE_JOB_LIST, job_list)):
            _require_success(_update_attribute(attributes, 0, attribute, values, c.sizeof(values), None, None))

        startup = StartupInfoEx()
        startup.startup.size = c.sizeof(startup)
        startup.startup.flags = subprocess.STARTF_USESTDHANDLES
        startup.startup.stdin, startup.startup.stdout, startup.startup.stderr = handles
        startup.attributes = c.addressof(attributes)
        process = ProcessInformation()
        environment = _wide_buffer("\0".join(f"{key}={env[key]}" for key in sorted(env, key=str.upper)) + "\0")
        flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | subprocess.CREATE_NO_WINDOW
        token = _worker_token()
        try:
            # The job list places the process in its job before any of its code can run.
            _require_success(_create_process(token, command[0], _wide_buffer(subprocess.list2cmdline(command)),
                                             None, None, True, flags, environment, os.fspath(cwd),
                                             c.byref(startup), c.byref(process)))
        finally:
            _winapi.CloseHandle(token)
        _winapi.CloseHandle(process.thread)
        return process.process
    finally:
        _delete_attributes(attributes)


def _inherit(stream, stack):
    current = _winapi.GetCurrentProcess()
    handle = _winapi.DuplicateHandle(current, msvcrt.get_osfhandle(stream.fileno()), current,
                                     0, True, _winapi.DUPLICATE_SAME_ACCESS)
    stack.callback(_winapi.CloseHandle, handle)
    return handle


def _remaining(deadline, cancel, output=b""):
    if cancel is not None and cancel.is_set():
        raise JobRunError("cancelled", bytes(output))
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise JobRunError("timeout", bytes(output))
    return remaining


def _collect(reader, process, deadline, output_limit, cancel):
    output = bytearray()
    while True:
        remaining = _remaining(deadline, cancel, output)
        try:
            chunk, _ = _winapi.ReadFile(reader, min(65536, output_limit + 1 - len(output)))
        except OSError as exc:
            if exc.winerror in (_winapi.ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
                break
            if exc.winerror != ERROR_NO_DATA:
                raise
            time.sleep(min(remaining, 0.01))
            continue
        if not chunk:
            break
        output.extend(chunk)
        if len(output) > output_limit:
            raise JobRunError("output_limit", bytes(output[:output_limit]))
    while True:
        remaining = _remaining(deadline, cancel, output)
        wait_ms = max(1, int(min(remaining, 0.025) * 1000))
        if _winapi.WaitForSingleObject(process, wait_ms) == _winapi.WAIT_OBJECT_0:
            return _winapi.GetExitCodeProcess(process), bytes(output)


def _active_processes(job):
    info = BasicAccountingInformation()
    _require_success(_job_information(job, JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION, c.byref(info),
                                      c.sizeof(info), None))
    return info.active_processes


def _reap_job(job, process):
    """Confirm the worker tree is gone before allowing disposable file cleanup."""
    try:
        with ExitStack() as handles:
            tracked = [process]
            if _active_processes(job):
                members = ProcessIdList()
                _require_success(_job_information(job, JOB_OBJECT_BASIC_PROCESS_ID_LIST, c.byref(members),
                                                  c.sizeof(members), None))
                for pid in members.process_ids[:members.listed]:
                    try:
                        handle = _winapi.OpenProcess(SYNCHRONIZE_PROCESS, False, pid)
                    except OSError as exc:
                        if exc.winerror != ERROR_INVALID_PARAMETER:
                            raise
                    else:
                        handles.callback(_winapi.CloseHandle, handle)
                        tracked.append(handle)
                _require_success(_terminate_job(job, 1))
            until = time.monotonic() + CLEANUP_SECONDS
            for handle in tracked:
                wait_ms = max(0, int((until - time.monotonic()) * 1000))
                if _winapi.WaitForSingleObject(handle, wait_ms) != _winapi.WAIT_OBJECT_0:
                    raise JobRunError("cleanup_error")
            while _active_processes(job):
                if time.monotonic() >= until:
                    raise JobRunError("cleanup_error")
                time.sleep(0.01)
    except OSError:
        raise JobRunError("cleanup_error") from None


def run_bounded(command, *, cwd, env, deadline, output_limit, limits, cancel=None,
                merge_stderr=False, input_data=None, confirm_cleanup=True):
    """Execute an internal command under a bounded job and an explicit child environment."""
    _remaining(deadline, cancel)
    try:
        with ExitStack() as resources:
            name = r"\\.\pipe\gcb-worker-" + uuid.uuid4().hex
            reader = _winapi.CreateNamedPipe(name, _winapi.PIPE_ACCESS_INBOUND | _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE,
                                             PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 65536, 0, _winapi.NULL)
            resources.callback(_winapi.CloseHandle, reader)
            job = _job(limits)
            process = None
            try:
                with ExitStack() as inherited:
                    writer = _winapi.CreateFile(name, _winapi.GENERIC_WRITE, 0, _winapi.NULL,
                                                _winapi.OPEN_EXISTING, 0, _winapi.NULL)
                    inherited.callback(_winapi.CloseHandle, writer)
                    os.set_handle_inheritable(writer, True)
                    if input_data is None:
                        stdin = inherited.enter_context(open(os.devnull, "rb"))
                    else:
                        stdin = inherited.enter_context(tempfile.TemporaryFile(mode="w+b", dir=cwd))
                        stdin.write(input_data)
                        stdin.seek(0)
                    stderr_handle = writer
                    if not merge_stderr:
                        stderr = inherited.enter_context(open(os.devnull, "wb"))
                        stderr_handle = _inherit(stderr, inherited)
                    handles = _inherit(stdin, inherited), writer, stderr_handle
                    _remaining(deadline, cancel)
                    process = _launch(command, cwd, env, job, handles)
                    resources.callback(_winapi.CloseHandle, process)
                return _collect(reader, process, deadline, output_limit, cancel)
            finally:
                try:
                    if confirm_cleanup and process is not None:
                        _reap_job(job, process)
                finally:
                    # The job handle is not inherited. Closing it is the fallback tree termination.
                    _winapi.CloseHandle(job)
                    if not confirm_cleanup and process is not None:
                        _winapi.WaitForSingleObject(process, 250)
    except OSError:
        raise JobRunError("worker_error") from None


def run_git(command, *, cwd, env, deadline, output_limit, input_data):
    """Keep the existing Git worker limits, output and failure contract."""
    try:
        return run_bounded(command, cwd=cwd, env=env, deadline=deadline, output_limit=output_limit,
                           limits=JobLimits(CPU_SECONDS, MEMORY_BYTES, ACTIVE_PROCESSES),
                           input_data=input_data, confirm_cleanup=False)
    except JobRunError as exc:
        code = "git_budget" if exc.state in {"timeout", "output_limit"} else "git_unavailable"
        raise WorkspaceError(code) from None
