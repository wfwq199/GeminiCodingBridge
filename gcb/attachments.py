"""Immutable objects, ZIP classification and revision-bound Worker inputs."""

import hashlib
import os
import re
import shutil
import stat
import struct
import sys
import zipfile
import zlib
from contextlib import contextmanager, nullcontext
from copy import copy

from . import capacity as cap
from .errors import WorkspaceError
from .project_tree import check_layout, omit_entry
from .publication import SHA256
from .task_storage import canonical_parts
from .workspace import PRIVATE_APPLICATION_DIRS, component_valid, private_component, safe_text


def pool_link(objects, name, info):
    return (SHA256.fullmatch(name) and stat.S_ISREG(info.st_mode)
            and os.path.samestat(info, (objects / name).lstat()))


def raw_path(name):
    if not isinstance(name, str) or len(name) > cap.MAX_PATH_LENGTH:
        raise WorkspaceError("path_denied")
    parts = name.split("/")
    if len(parts) > 16 or not all(component_valid(p) and len(p.encode("utf8")) <= 255 for p in parts):
        raise WorkspaceError("path_denied")
    return parts


def check_namespace(files, attachments, *, parse_path=raw_path):
    """Check names, including implicit directories, independently of storage quotas."""
    kinds = {}

    def add(path, directory):
        parts = parse_path(path)
        for i in range(len(parts)):
            prefix = "/".join(parts[: i + 1])
            kind = (prefix, i < len(parts) - 1 or directory)
            if kinds.setdefault(prefix.casefold(), kind) != kind:
                raise WorkspaceError("edit_conflict")

    for path, value in files.items():
        add(path, value is None)
    for name in attachments:
        if name in files:
            raise WorkspaceError("edit_conflict")
        add(name, False)
    return len(kinds)


def validate_layout(files, attachments, *, parse_path=raw_path, report_blockers=False):
    if not isinstance(attachments, dict) or len(attachments) + len(files) > cap.ENTRIES:
        raise WorkspaceError("edit_limit")
    entries = check_namespace(files, attachments, parse_path=parse_path)
    total = 0
    blocked = []
    for name, item in attachments.items():
        if (
            not isinstance(item, dict)
            or set(item) != {"sha256", "bytes", "relative"}
            or not isinstance(item["sha256"], str)
            or not re.fullmatch("[0-9a-f]{64}", item["sha256"])
            or type(item["bytes"]) is not int
            or not 0 <= item["bytes"] <= cap.UPLOAD_FILE
            or type(item["relative"]) is not bool
        ):
            raise WorkspaceError("edit_conflict")
        if item["relative"] and "/" in name and files.get(name.rsplit("/", 1)[0], False) is not None:
            blocked.append(name)
        total += item["bytes"]
    if blocked:
        # Never disclose names read from an unverified journal or upload.
        raise WorkspaceError("edit_conflict", hint="asset_parent", blocked_assets=blocked if report_blockers else None)
    if total > cap.PROJECT_ATTACHMENTS or entries > cap.ENTRIES:
        raise WorkspaceError("edit_limit")


def sha_file(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def checked_file(path, size, sha, *, error="task_drift"):
    try:
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_size == size and sha_file(path) == sha:
            return info
    except FileNotFoundError:
        pass
    raise WorkspaceError(error)


@contextmanager
def checked_zip_stream(path):
    # Bound metadata allocation before ZipFile builds its in-memory index.
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        f.seek(max(0, size - 65557))
        tail = f.read()
        end = tail.rfind(b"PK\x05\x06")
        if end < 0 or end + 22 > len(tail):
            raise ValueError("Missing ZIP directory")
        disk, start_disk, local, count, length, start, comment = struct.unpack_from("<4H2IH", tail, end + 4)
        if (
            disk
            or start_disk
            or local != count
            or count > cap.ENTRIES
            or length > 8 * cap.MIB
            or end + 22 + comment != len(tail)
            or start + length != size - 22 - comment
        ):
            raise ValueError("Unsupported or oversized ZIP directory")
        f.seek(start)
        for _ in range(count):
            header = f.read(46)
            if len(header) != 46 or header[:4] != b"PK\x01\x02":
                raise ValueError("Invalid ZIP directory")
            f.seek(sum(struct.unpack_from("<3H", header, 28)), 1)
        if f.tell() != start + length:
            raise ValueError("Invalid ZIP entry count")
        yield f


def copy_member(archive, item, out=None):
    # ZipExtFile normally stops at file_size, hiding excess decompressed data.
    readable = copy(item)
    readable.file_size += 1
    block_size = 4096 if item.compress_type in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA) else cap.MIB
    length, crc = 0, 0
    with archive.open(readable) as source:
        while data := source.read1(min(block_size, readable.file_size - length)):
            length += len(data)
            if length > item.file_size:
                raise zipfile.BadZipFile(f"Incorrect ZIP member size: {item.filename!r}")
            if out is not None and out.write(data) != len(data):
                raise ValueError(f"Incomplete ZIP member write: {item.filename!r}")
            crc = zlib.crc32(data, crc)
    if length != item.file_size or crc != item.CRC:
        raise zipfile.BadZipFile(f"Incorrect ZIP member size or CRC: {item.filename!r}")


def read_member(source, size, sha=None):
    """Read bounded text; raw replacements must match what is being classified."""
    if not stat.S_ISREG(source.lstat().st_mode):
        raise WorkspaceError("task_drift")
    with source.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size or (sha is not None and hashlib.sha256(data).hexdigest() != sha):
        raise WorkspaceError("upload_digest" if sha is not None else "task_drift")
    return data


def asset_text(name, source, size, sha=None):
    """Check a source ZIP member. Only ordinary unsupported bytes may become assets."""
    if any(private_component(p.lstrip(".")) or p.casefold() in PRIVATE_APPLICATION_DIRS or omit_entry(p)
           for p in raw_path(name)):
        raise WorkspaceError("upload_sensitive")
    if size > cap.FILE:
        return None
    data = read_member(source, size, sha)
    try:
        safe_text(data, sensitive_error="upload_sensitive")
        canonical_parts(name, project=True)
    except WorkspaceError as exc:
        if exc.code in ("text_denied", "path_denied"):
            return None
        raise
    return data


def unpack(source, stage, *, reserve=nullcontext):
    """Preserve ordinary bytes exactly. Reject the entire archive on unsafe names or unsupported types."""
    files, blobs, seen = {}, {}, set()
    with zipfile.ZipFile(source) as z:
        items = z.infolist()
        size = sum(item.file_size for item in items)
        if len(items) > cap.ENTRIES or size > cap.BATCH:
            raise WorkspaceError("edit_limit")
        with reserve(size):
            text_bytes = 0
            for i, item in enumerate(items):
                directory = item.is_dir()
                name = item.filename.removesuffix("/")
                parts = raw_path(name)
                kind = stat.S_IFMT(item.external_attr >> 16)
                if (
                    item.orig_filename != item.filename
                    or name.casefold() in seen
                    or item.flag_bits & 1
                    or kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    or directory
                    and item.file_size
                    or any(omit_entry(p) for p in parts)
                ):
                    raise ValueError(f"Unsupported ZIP member: {name!r}")
                seen.add(name.casefold())
                for end in range(1, len(parts) + int(directory)):
                    parent = "/".join(parts[:end])
                    canonical_parts(parent, file=False, project=True)
                    if files.setdefault(parent, None) is not None or parent in blobs:
                        raise ValueError(f"Conflicting ZIP directory: {parent!r}")
                if directory:
                    copy_member(z, item)
                    continue
                if name in files or item.file_size > cap.UPLOAD_FILE:
                    raise ValueError(f"Conflicting or oversized ZIP member: {name!r}")
                dest = stage / str(i)
                with dest.open("xb") as out:
                    copy_member(z, item, out)
                data = asset_text(name, dest, item.file_size)
                if data is not None and text_bytes + item.file_size <= cap.TEXT:
                    files[name] = data
                    text_bytes += len(data)
                    dest.unlink()
                    continue
                blobs[name] = (dict(bytes=item.file_size, sha256=sha_file(dest), relative=True), dest)
    check_layout(files)
    validate_layout(files, {k: v[0] for k, v in blobs.items()})
    return files, blobs


def clear_worker_view(root):
    # Called only under the controller's job lease with the unit stopped.
    root.mkdir(mode=0o755, exist_ok=True)
    if sys.platform == "linux":
        from .linuxfs import clear_worker_inputs

        try:
            return clear_worker_inputs(root)
        except OSError:
            raise WorkspaceError("task_drift") from None
    if not stat.S_ISDIR(root.lstat().st_mode) or root.is_mount():
        raise WorkspaceError("task_drift")
    for child in root.iterdir():
        if stat.S_ISDIR(child.lstat().st_mode):
            shutil.rmtree(child)
        else:
            child.unlink()
    root.chmod(0o755)


def worker_view(root, objects, manifest):
    clear_worker_view(root)
    for name, item in manifest.items():
        source = objects / item["sha256"]
        checked_file(source, item["bytes"], item["sha256"])
        dest = root.joinpath(*raw_path(name))
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.link(source, dest)
        # Systemd binds this directory read-only under the worker identity.
        for directory in dest.parents:
            if directory == root:
                break
            directory.chmod(0o755)
