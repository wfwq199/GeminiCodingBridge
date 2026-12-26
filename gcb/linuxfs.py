"""Descriptor-relative Linux primitives used by the shared workspace and journal."""
import ctypes
import fcntl
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass

from .linux_audit import _check_mount, _mount_id, _open_at, _open_directory

DIRECTORY = 1
UNSAFE_ATTRIBUTES = 2
_libc = ctypes.CDLL(None, use_errno=True)
_rename = _libc.renameat2
_rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
_rename.restype = ctypes.c_int


@dataclass(frozen=True)
class Entry:
    size: int
    identity: tuple[int, int]


def check_task_parent(path):
    fd = _open_directory(path, os.geteuid())
    try:
        _check_mount(_mount_id(fd))
    finally:
        os.close(fd)


def component(name):
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise OSError("Expected a single path component")
    return name


@contextmanager
def open_volume(drive):
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        yield fd, "/", Entry(info.st_size, (info.st_dev, info.st_ino))
    finally:
        os.close(fd)


@contextmanager
def open_child(parent, parent_name, name, directory, *, data=True, exclusive=False, same_mount=True):
    # O_PATH inspects special files without opening a device or waiting on a FIFO.
    pin = _open_at(parent, component(name), os.O_PATH, same_mount=same_mount)
    try:
        info = os.fstat(pin)
        if directory:
            valid = stat.S_ISDIR(info.st_mode)
        else:
            valid = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        if not valid:
            raise OSError("Unsupported workspace object")
        flags = os.O_RDONLY | (os.O_DIRECTORY if directory else 0)
        fd = os.open(f"/proc/self/fd/{pin}", flags | os.O_CLOEXEC)
        try:
            if exclusive:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield fd, name, Entry(info.st_size, (info.st_dev, info.st_ino))
        finally:
            os.close(fd)
    finally:
        os.close(pin)


def open_ancestor(parent, parent_name, name):
    # systemd may bind the trusted data root. Only cross mounts below protected root-owned ancestors.
    info = os.fstat(parent)
    trusted = info.st_uid == 0 and not info.st_mode & 0o022
    return open_child(parent, parent_name, name, True, same_mount=not trusted)


@contextmanager
def mkdir_child(parent, parent_name, name):
    os.mkdir(component(name), 0o700, dir_fd=parent)
    os.fsync(parent)
    with open_child(parent, parent_name, name, True) as node:
        yield node


def entries(fd, *, allow_hardlinks=False):
    with os.scandir(fd) as items:
        for item in items:
            info = item.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                yield item.name, DIRECTORY
            elif stat.S_ISREG(info.st_mode) and (allow_hardlinks or info.st_nlink == 1):
                yield item.name, 0
            else:
                yield item.name, UNSAFE_ATTRIBUTES


def read_bytes(fd, size):
    with os.fdopen(os.dup(fd), "rb") as stream:
        return stream.read(size)


def write_new_child(parent, parent_name, name, data):
    fd = _open_at(parent, component(name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode=0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(parent)


def prepare_record(parent, name, data):
    # On ext4, only a complete record becomes visible. Sync it before the
    # first generation directory entry can exist.
    fd = _open_at(parent, ".", os.O_TMPFILE | os.O_WRONLY, mode=0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)
        os.link(f"/proc/self/fd/{fd}", component(name), dst_dir_fd=parent, follow_symlinks=True)
    os.fsync(parent)


def publish_record(parent, name, target):
    if _rename(parent, os.fsencode(component(name)), parent, os.fsencode(component(target)), 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    os.fsync(parent)


def _empty_directory(fd, *, allow_hardlinks=False):
    # Every descent, including the view root, uses openat2 with NO_XDEV.
    for leaf, attributes in list(entries(fd, allow_hardlinks=allow_hardlinks)):
        if attributes & UNSAFE_ATTRIBUTES:
            raise OSError("Unexpected object during cleanup")
        if attributes & DIRECTORY:
            with open_child(fd, None, leaf, True) as (child, _, _):
                _empty_directory(child, allow_hardlinks=allow_hardlinks)
            os.rmdir(leaf, dir_fd=fd)
        else:
            os.unlink(component(leaf), dir_fd=fd)


def clear_worker_inputs(root):
    parent = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with open_child(parent, None, root.name, True) as (fd, _, _):
            _empty_directory(fd, allow_hardlinks=True)
            os.fchmod(fd, 0o755)
    finally:
        os.close(parent)


def discard_unpublished(parent, generation, pending):
    """Discard only a known failed write, without following links or crossing mounts."""
    try:
        with open_child(parent, None, generation, True) as (fd, _, _):
            _empty_directory(fd)
        os.rmdir(generation, dir_fd=parent)
    except FileNotFoundError:
        pass
    # Keep the ownership evidence until the entire tree is durably gone.
    os.fsync(parent)
    try:
        os.unlink(component(pending), dir_fd=parent)
    except FileNotFoundError:
        return
    os.fsync(parent)
