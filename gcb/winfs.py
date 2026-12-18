"""Verified NTFS directory-relative handles. No user path is opened by Win32 name."""

import ctypes as c
from contextlib import contextmanager
from ctypes import wintypes as w
from dataclasses import dataclass

kernel = c.WinDLL("kernel32", use_last_error=True)
ntdll = c.WinDLL("ntdll")


def bind(dll, name, result, *arguments):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = arguments
    return fn


class UnicodeString(c.Structure):
    _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("buffer", w.LPWSTR)]


class ObjectAttributes(c.Structure):
    _fields_ = [("length", w.ULONG), ("root", w.HANDLE), ("name", c.POINTER(UnicodeString)),
                ("attributes", w.ULONG), ("security", c.c_void_p), ("quality", c.c_void_p)]


class IOStatus(c.Structure):
    _fields_ = [("status", c.c_void_p), ("information", c.c_size_t)]


class HandleInfo(c.Structure):
    _fields_ = [("attributes", w.DWORD), ("created", w.FILETIME), ("accessed", w.FILETIME),
                ("modified", w.FILETIME), ("volume", w.DWORD), ("size_high", w.DWORD),
                ("size_low", w.DWORD), ("links", w.DWORD), ("id_high", w.DWORD), ("id_low", w.DWORD)]


class DirectoryInfo(c.Structure):
    _fields_ = [("next_entry", w.DWORD), ("file_index", w.DWORD), ("times", c.c_int64 * 4),
                ("end_of_file", c.c_int64), ("allocation_size", c.c_int64),
                ("attributes", w.DWORD), ("name_bytes", w.DWORD), ("ea_size", w.DWORD),
                ("short_name_length", c.c_byte), ("short_name", c.c_wchar * 12),
                ("file_id", c.c_int64), ("name", c.c_wchar)]


class RenameInfo(c.Structure):
    _fields_ = [("flags", w.ULONG), ("root", w.HANDLE), ("name_bytes", w.ULONG), ("name", c.c_wchar)]


create = bind(kernel, "CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p,
              w.DWORD, w.DWORD, w.HANDLE)
close = bind(kernel, "CloseHandle", w.BOOL, w.HANDLE)
open_relative = bind(ntdll, "NtCreateFile", c.c_long, c.POINTER(w.HANDLE), w.DWORD,
                     c.POINTER(ObjectAttributes), c.POINTER(IOStatus), c.c_void_p, w.ULONG,
                     w.ULONG, w.ULONG, w.ULONG, c.c_void_p, w.ULONG)
set_information = bind(ntdll, "NtSetInformationFile", c.c_long, w.HANDLE, c.POINTER(IOStatus),
                       c.c_void_p, w.ULONG, w.ULONG)
dos_error = bind(ntdll, "RtlNtStatusToDosError", w.ULONG, c.c_long)
information = bind(kernel, "GetFileInformationByHandle", w.BOOL, w.HANDLE, c.POINTER(HandleInfo))
final_path = bind(kernel, "GetFinalPathNameByHandleW", w.DWORD, w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
directory_info = bind(kernel, "GetFileInformationByHandleEx", w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
read = bind(kernel, "ReadFile", w.BOOL, w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p)
write = bind(kernel, "WriteFile", w.BOOL, w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p)
flush = bind(kernel, "FlushFileBuffers", w.BOOL, w.HANDLE)
drive_type = bind(kernel, "GetDriveTypeW", w.UINT, w.LPCWSTR)
volume_info = bind(kernel, "GetVolumeInformationByHandleW", w.BOOL, w.HANDLE, w.LPWSTR, w.DWORD,
                   c.POINTER(w.DWORD), c.POINTER(w.DWORD), c.POINTER(w.DWORD), w.LPWSTR, w.DWORD)

DIRECTORY = 0x10
REPARSE_POINT = 0x400
UNSAFE_ATTRIBUTES = REPARSE_POINT | 0x40 | 0x1000 | 0x40000 | 0x400000
FILE_READ_ATTRIBUTES = 0x80
SYNCHRONIZE = 0x100000
FILE_READ_DATA_OR_LIST_DIRECTORY = 0x1
GENERIC_WRITE = 0x40000000
DELETE = 0x10000
SHARE_READ = 0x1
SHARE_WRITE = 0x2
FILE_OPEN = 1
FILE_CREATE = 2
FILE_WRITE_THROUGH = 0x2
FILE_RENAME_INFORMATION = 10


class UnsafeObject(OSError):
    """The filesystem object does not match the workspace policy."""


@dataclass(frozen=True)
class Entry:
    attributes: int
    size: int
    identity: tuple[int, int, int]


def inspect(handle, directory):
    info = HandleInfo()
    if not information(handle, c.byref(info)):
        raise c.WinError(c.get_last_error())
    if (info.attributes & UNSAFE_ATTRIBUTES or bool(info.attributes & DIRECTORY) != directory
            or (not directory and info.links != 1)):
        raise UnsafeObject("unsupported filesystem object")
    return Entry(info.attributes, (info.size_high << 32) | info.size_low,
                 (info.volume, info.id_high, info.id_low))


def matching_name(handle, expected):
    buffer = c.create_unicode_buffer(32768)
    length = final_path(handle, buffer, len(buffer), 0)
    if not length or length >= len(buffer):
        raise UnsafeObject("unverified filesystem name")
    if buffer.value.lower() != expected.lower():
        raise UnsafeObject("filesystem alias denied")


@contextmanager
def open_volume(drive):
    root = drive + "\\"
    if drive_type(root) != 3:  # DRIVE_FIXED
        raise UnsafeObject("workspace requires a local fixed drive")
    name = "\\\\?\\" + root
    handle = create(name, SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA_OR_LIST_DIRECTORY,
                    SHARE_READ | SHARE_WRITE, None, 3, 0x02200000, None)
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        matching_name(handle, name)
        filesystem = c.create_unicode_buffer(32)
        if not volume_info(handle, None, 0, None, None, None, filesystem, len(filesystem)):
            raise c.WinError(c.get_last_error())
        if filesystem.value != "NTFS":
            raise UnsafeObject("workspace requires NTFS")
        yield handle, name, inspect(handle, True)
    finally:
        close(handle)


@contextmanager
def _child(parent, parent_name, name, directory, *, access, share, disposition, extra_options=0):
    byte_length = len(name.encode("utf-16-le", errors="surrogatepass"))
    native_name = UnicodeString(byte_length, byte_length + 2, name)
    # OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE. FILE_OPEN_REPARSE_POINT also
    # prevents following the final component. Always inspect the opened handle.
    attrs = ObjectAttributes(c.sizeof(ObjectAttributes), parent, c.pointer(native_name), 0x1040, None, None)
    handle = w.HANDLE()
    io = IOStatus()
    options = 0x00200020 | (0x1 if directory else 0x40) | extra_options
    status = open_relative(c.byref(handle), access, c.byref(attrs), c.byref(io),
                           None, 0, share, disposition, options, None, 0)
    if status != 0:
        raise c.WinError(dos_error(status))
    try:
        entry = inspect(handle, directory)
        actual = parent_name.rstrip("\\") + "\\" + name
        matching_name(handle, actual)
        yield handle, actual, entry
    finally:
        close(handle)


def open_child(parent, parent_name, name, directory, *, data=True, exclusive=False):
    if exclusive and (directory or not data):
        raise ValueError("Exclusive leases require a readable regular file")
    access = SYNCHRONIZE | FILE_READ_ATTRIBUTES
    if data or directory:
        access |= FILE_READ_DATA_OR_LIST_DIRECTORY
    share = 0 if exclusive else SHARE_READ
    if directory:
        share |= SHARE_WRITE
    return _child(parent, parent_name, name, directory, access=access, share=share, disposition=FILE_OPEN)


def open_ancestor(parent, parent_name, name):
    return open_child(parent, parent_name, name, True)


def _checked_write_name(name):
    # Workspace imports winfs for the read side and owns the shared component policy.
    from .workspace import component_valid

    if not isinstance(name, str) or not component_valid(name) or len(name.encode("utf-16-le")) > 510:
        raise UnsafeObject("invalid creation name")


def mkdir_child(parent, parent_name, name):
    _checked_write_name(name)
    inspect(parent, True)
    matching_name(parent, parent_name)
    access = SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA_OR_LIST_DIRECTORY
    return _child(parent, parent_name, name, True, access=access, share=SHARE_READ | SHARE_WRITE,
                  disposition=FILE_CREATE)


def _rename_as_sibling(handle, name):
    encoded = name.encode("utf-16-le")
    buffer = c.create_string_buffer(c.sizeof(RenameInfo) + len(encoded))
    request = RenameInfo.from_buffer(buffer)
    # Zero flags mean no replacement. A NULL root plus simple name means same parent.
    request.name_bytes = len(encoded)
    c.memmove(c.addressof(buffer) + RenameInfo.name.offset, encoded, len(encoded))
    io = IOStatus()
    status = set_information(handle, c.byref(io), buffer, len(buffer), FILE_RENAME_INFORMATION)
    if status != 0:
        raise c.WinError(dos_error(status))


def write_new_child(parent, parent_name, name, data, *, publish_as=None):
    """Create and flush a regular file, optionally promoting it to a new sibling name.

    Errors before promotion can leave the staging name. Only the caller can decide
    how to recover higher-level transaction state after an ambiguous I/O failure.
    """
    _checked_write_name(name)
    if publish_as is not None:
        _checked_write_name(publish_as)
        if name.casefold() == publish_as.casefold():
            raise UnsafeObject("staging and published names must be distinct")
    if not isinstance(data, bytes):
        raise TypeError("NTFS writes require bytes")
    inspect(parent, True)
    matching_name(parent, parent_name)
    access = GENERIC_WRITE | SYNCHRONIZE | FILE_READ_ATTRIBUTES
    if publish_as is not None:
        access |= DELETE
    with _child(parent, parent_name, name, False, access=access, share=0, disposition=FILE_CREATE,
                extra_options=FILE_WRITE_THROUGH) as (handle, _, initial):
        offset = 0
        while offset < len(data):
            chunk = data[offset:offset + 65536]
            count = w.DWORD()
            if not write(handle, chunk, len(chunk), c.byref(count), None):
                raise c.WinError(c.get_last_error())
            if not 0 < count.value <= len(chunk):
                raise OSError("unexpected write length")
            offset += count.value
        if not flush(handle):
            raise c.WinError(c.get_last_error())
        entry = inspect(handle, False)
        if entry.identity != initial.identity or entry.size != len(data):
            raise UnsafeObject("file changed during creation")
        if publish_as is not None:
            _rename_as_sibling(handle, publish_as)
            matching_name(handle, parent_name.rstrip("\\") + "\\" + publish_as)
        return entry


def entries(handle):
    buffer = c.create_string_buffer(16384)
    name_offset = DirectoryInfo.name.offset
    info_class = 11  # FileIdBothDirectoryRestartInfo
    while True:
        if not directory_info(handle, info_class, buffer, len(buffer)):
            error = c.get_last_error()
            if error == 18:  # ERROR_NO_MORE_FILES
                return
            raise c.WinError(error)
        info_class = 10  # FileIdBothDirectoryInfo
        offset = 0
        while True:
            item = DirectoryInfo.from_buffer(buffer, offset)
            start = offset + name_offset
            end = start + item.name_bytes
            if item.name_bytes % 2 or end > len(buffer):
                raise UnsafeObject("invalid directory record")
            name = buffer[start:end].decode("utf-16-le", errors="surrogatepass")
            if name not in (".", ".."):
                yield name, item.attributes
            if not item.next_entry:
                break
            if item.next_entry < name_offset or offset + item.next_entry + c.sizeof(DirectoryInfo) > len(buffer):
                raise UnsafeObject("invalid directory record")
            offset += item.next_entry


def read_bytes(handle, size):
    buffer = c.create_string_buffer(min(size, 65536))
    parts = []
    while size:
        count = w.DWORD()
        if not read(handle, buffer, min(size, len(buffer)), c.byref(count), None):
            error = c.get_last_error()
            if error != 38:  # ERROR_HANDLE_EOF
                raise c.WinError(error)
            break
        if not count.value:
            break
        parts.append(buffer[:count.value])
        size -= count.value
    return b"".join(parts)
