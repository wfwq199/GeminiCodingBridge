"""Exclusive, bounded audit storage for the Linux amd64 profiles."""

import ctypes
import fcntl
import json
import os
import stat
import time
from datetime import datetime, timezone
from threading import Lock

from .errors import MESSAGES
from .config import check_linux_audit_path, check_linux_target

MAX_LOG_BYTES = 1024 * 1024
LOG_NAMES = ("events.jsonl", "events.jsonl.1", "events.jsonl.2", "events.jsonl.3")
LEASE_NAME = ".events.lock"
TOOLS = {"ping", "unknown"}
OUTCOMES = {
    "ok", "unknown_tool", "read_scope_required", "invalid_arguments", "too_busy",
    "request_cancelled", "internal_error",
}

# Linux x86-64 uapi. The supported platform is checked before constructing the audit.
SYS_OPENAT2 = 437
RESOLVE_NO_XDEV = 0x01
RESOLVE_NO_MAGICLINKS = 0x02
RESOLVE_NO_SYMLINKS = 0x04
RESOLVE_BENEATH = 0x08
SAFE_RESOLVE = RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


_syscall = ctypes.CDLL(None, use_errno=True).syscall
_syscall.argtypes = (ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(OpenHow), ctypes.c_size_t)
_syscall.restype = ctypes.c_long


def _open_at(parent, name, flags, *, mode=0, same_mount=True):
    resolve = SAFE_RESOLVE | (RESOLVE_NO_XDEV if same_mount else 0)
    how = OpenHow(flags | os.O_CLOEXEC, mode, resolve)
    fd = _syscall(SYS_OPENAT2, parent, os.fsencode(name), ctypes.byref(how), ctypes.sizeof(how))
    if fd < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return fd


def _identity(info):
    return info.st_dev, info.st_ino


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        for line in stream:
            if line.startswith("mnt_id:"):
                return line.split()[1]
    raise OSError("Audit directory mount ID is unavailable")


def _check_mount(mount_id):
    with open("/proc/self/mountinfo", "rb") as stream:
        for line in stream:
            before, _, after = line.partition(b" - ")
            if before.split(maxsplit=1)[0] == mount_id.encode("ascii") and after.split()[:1] == [b"ext4"]:
                return
    raise OSError("Audit directory must be on a verified ext4 mount")


def _open_directory(path, uid):
    # Only administrators can define mount points or replace this ancestry.
    # A systemd private bind of the final directory is allowed. Its contents may
    # never cross a mount boundary, including a bind mount of one file.
    parent = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, part in enumerate(path.parts[1:], 1):
            info = os.fstat(parent)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise OSError("Audit directory ancestors must be root-owned and protected")
            final = index == len(path.parts) - 1
            flags = os.O_DIRECTORY | (os.O_RDONLY if final else os.O_PATH)
            child = _open_at(parent, part, flags, same_mount=False)
            os.close(parent)
            parent = child
        info = os.fstat(parent)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError("Audit directory must be owned by the service uid with mode 0700")
    except BaseException:
        os.close(parent)
        raise
    return parent


class LinuxAudit:
    def __init__(self, directory, *, coding=False, execution=False, projects=False):
        self.coding = coding
        self.tools = TOOLS
        self.outcomes = OUTCOMES
        if coding:
            self.tools = TOOLS | {"task_init", "get_workspace_info", "list_files", "get_file_info", "read_file",
                                  "search_code", "preview_patch", "apply_patch", "replace_text", "create_file",
                                  "get_changes", "rollback_changes"}
            self.outcomes = OUTCOMES | MESSAGES.keys() | {"edit_intent"}
        if execution:
            self.tools |= {"run_program", "test_project", "get_run", "cancel_run"}
            self.outcomes |= {"run_intent"}
        if projects:
            self.outcomes |= {"mutation_intent"}
            self.tools |= {"list_projects", "select_project", "create_project", "edit_tree",
                           "project_history", "export_project", "run_command", "review_run_changes", "apply_run_changes"}
            self.tools |= {"publish_artifact", "list_deliveries", "get_delivery", "revoke_delivery",
                           "manage_delivery_retention", "enable_static_preview", "create_upload", "get_upload_status",
                           "import_upload", "list_attachments", "remove_attachment"}
        check_linux_target()
        check_linux_audit_path(directory)
        self._uid = os.geteuid()
        if not self._uid or os.getuid() != self._uid:
            raise OSError("Audit requires a dedicated non-root service identity")
        self._directory = directory
        self._mutex = Lock()
        self._dir_fd = None
        self._lease = None
        self._active = None
        self._failed = False
        try:
            self._dir_fd = _open_directory(directory, self._uid)
            self._directory_id = _identity(os.fstat(self._dir_fd))
            self._mount = _mount_id(self._dir_fd)
            _check_mount(self._mount)
            self._lease = self._open_log(LEASE_NAME, os.O_RDWR, create=True)
            fcntl.flock(self._lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._inspect_layout()
            self._active = self._open_log(LOG_NAMES[0], os.O_RDWR | os.O_APPEND, create=True)
            self._check_names()
            os.fsync(self._dir_fd)
        except BaseException:
            self.close()
            raise

    def _inspect(self, fd, name):
        info = os.fstat(fd)
        limit = 0 if name == LEASE_NAME else MAX_LOG_BYTES
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self._uid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_dev != self._directory_id[0] or info.st_size > limit):
            raise OSError("Unsafe audit file")
        return info

    def _open_log(self, name, flags, *, create=False, exclusive=False):
        if create:
            try:
                fd = _open_at(self._dir_fd, name, flags | os.O_CREAT | os.O_EXCL, mode=0o600)
            except FileExistsError:
                if exclusive:
                    raise
            else:
                try:
                    self._inspect(fd, name)
                except BaseException:
                    os.close(fd)
                    raise
                return fd
        # O_PATH makes the type/owner checks side-effect free even for a FIFO or device.
        pin = _open_at(self._dir_fd, name, os.O_PATH)
        try:
            expected = self._inspect(pin, name)
            fd = os.open(f"/proc/self/fd/{pin}", flags | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
            try:
                if _identity(self._inspect(fd, name)) != _identity(expected):
                    raise OSError("Audit file identity changed")
            except BaseException:
                os.close(fd)
                raise
            return fd
        finally:
            os.close(pin)

    def _inspect_layout(self):
        with os.scandir(self._dir_fd) as entries:
            for entry in entries:
                if entry.name not in (*LOG_NAMES, LEASE_NAME):
                    raise OSError("Unexpected entry in the audit directory")
                if entry.name == LEASE_NAME:
                    continue
                fd = self._open_log(entry.name, os.O_RDONLY)
                try:
                    size = self._inspect(fd, entry.name).st_size
                    if size and os.pread(fd, 1, size - 1) != b"\n":
                        raise OSError("Incomplete audit record requires operator review")
                finally:
                    os.close(fd)

    def _check_names(self):
        current = _open_directory(self._directory, self._uid)
        try:
            if _identity(os.fstat(current)) != self._directory_id or _mount_id(current) != self._mount:
                raise OSError("Audit directory identity changed")
        finally:
            os.close(current)
        for fd, name in ((self._lease, LEASE_NAME), (self._active, LOG_NAMES[0])):
            pin = _open_at(self._dir_fd, name, os.O_PATH)
            try:
                if _identity(self._inspect(fd, name)) != _identity(self._inspect(pin, name)):
                    raise OSError("Audit file name changed")
            finally:
                os.close(pin)

    def _rotate(self):
        self._inspect_layout()
        active, self._active = self._active, None
        os.close(active)
        for index in range(len(LOG_NAMES) - 1, 0, -1):
            try:
                os.replace(LOG_NAMES[index - 1], LOG_NAMES[index],
                           src_dir_fd=self._dir_fd, dst_dir_fd=self._dir_fd)
            except FileNotFoundError:
                continue
        self._active = self._open_log(LOG_NAMES[0], os.O_RDWR | os.O_APPEND, create=True, exclusive=True)
        os.fsync(self._dir_fd)
        self._check_names()

    def close(self):
        with self._mutex:
            self._failed = True
            for attr in ("_active", "_lease", "_dir_fd"):
                fd = getattr(self, attr)
                if fd is not None:
                    setattr(self, attr, None)
                    os.close(fd)

    def record(self, tool, outcome, started, *, revision=None, result_bytes=None):
        if (tool not in self.tools or outcome not in self.outcomes
                or (revision is not None and (not self.coding or type(revision) is not int or revision < 0))
                or (result_bytes is not None and (not self.coding or type(result_bytes) is not int or result_bytes < 0))):
            raise OSError("Invalid Linux minimal audit event")
        payload = (json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            **({"revision": revision} if revision is not None else {}),
            **({"result_bytes": result_bytes} if result_bytes is not None else {}),
            "tool": tool,
            "outcome": outcome,
            "duration_ms": round((time.monotonic() - started) * 1000),
        }, separators=(",", ":")) + "\n").encode("ascii")
        with self._mutex:
            if self._failed:
                raise OSError("Tool audit is unavailable")
            try:
                self._check_names()
                size = self._inspect(self._active, LOG_NAMES[0]).st_size
                if len(payload) > MAX_LOG_BYTES:
                    raise OSError("Audit record exceeds its size limit")
                if size + len(payload) > MAX_LOG_BYTES:
                    self._rotate()
                if os.write(self._active, payload) != len(payload):
                    raise OSError("Incomplete audit write")
                os.fsync(self._active)
            except OSError:
                self._failed = True
                raise
