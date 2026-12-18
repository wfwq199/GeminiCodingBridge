"""Bounded P4.3c operator exchange. The wire codec is also used on Windows."""
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from gcb import capacity


PROJECT_ROOT = Path("/var/lib/gcb-p43c-projects")
RESULT_ROOT = Path("/var/lib/gcb-p43c-results")
ARTIFACT_LIMIT = capacity.BUILD_ZIP
RECEIPT_LIMIT = 4096
CHUNK = 48 * 1024  # divisible by three; LF or CRLF after each base64 record
PROJECT = r"[a-z][a-z0-9-]{0,39}"
REVISION = r"(?:0|[1-9][0-9]{0,3})"
RUN_ID = r"[0-9a-f]{32}"
DIGEST = r"[0-9a-f]{64}"
REQUESTS = {
    "import": PROJECT, "archive": f"{PROJECT} {REVISION}", "export": f"{PROJECT} {REVISION}",
    "artifact": f"{PROJECT} {REVISION} {RUN_ID}", "clean-artifact": f"{PROJECT} {REVISION} {RUN_ID}",
    "clean-cache": PROJECT,
}


def request_id(parts):
    op = parts[0] if parts else ""
    if op not in REQUESTS or not re.fullmatch(REQUESTS[op], " ".join(parts[1:]), flags=re.ASCII):
        raise ValueError("Invalid operator action, project, revision or run ID")
    return " ".join(parts)


def write_frame(stream, identity, data):
    sha = hashlib.sha256(data).hexdigest()
    stream.write(f"GCB43C/1 {identity} {len(data)} {sha}\n".encode("ascii"))
    for i in range(0, len(data), CHUNK):
        stream.write(base64.b64encode(data[i:i + CHUNK]) + b"\n")


def write_file_frame(stream, identity, source, size, sha):
    stream.write(f"GCB43C/1 {identity} {size} {sha}\n".encode("ascii"))
    source.seek(0)
    while block := source.read(CHUNK):
        stream.write(base64.b64encode(block) + b"\n")


def read_frame(stream, identity, limit, destination=None):
    header = stream.readline(512)
    pattern = rb"GCB43C/1 " + re.escape(identity.encode("ascii")) + rb" (0|[1-9][0-9]{0,10}) ([0-9a-f]{64})\r?\n"
    match = re.fullmatch(pattern, header)
    if not match or int(match[1]) > limit:
        raise ValueError("Unexpected frame identity, header or payload length")
    count = int(match[1])
    data = bytearray()
    received = 0
    digest = hashlib.sha256()
    while received < count:
        size = min(count - received, CHUNK)
        width = 4 * ((size + 2) // 3)
        line = stream.readline(width + 2)
        raw = line.removesuffix(b"\n").removesuffix(b"\r")
        if not line.endswith(b"\n") or len(raw) != width:
            raise ValueError("Incomplete or oversized base64 record")
        chunk = base64.b64decode(raw, validate=True)
        if len(chunk) != size:
            raise ValueError("Invalid decoded size")
        if destination is None:
            data.extend(chunk)
        else:
            destination.write(chunk)
        digest.update(chunk)
        received += size
    if stream.read(1) or digest.hexdigest().encode("ascii") != match[2]:
        raise ValueError("Transfer digest or trailing data mismatch")
    return data if destination is None else digest.hexdigest()


def archive_project(catalog, project, revision):
    from gcb.linuxfs import _rename
    from gcb.errors import WorkspaceError

    archive = catalog.root / ".archived"
    try:
        with catalog.store(project, selected=False) as store:
            store.current(revision)
            # Both operations below are serialized with every create and edit.
            # An atomic file/directory exchange always reserves the original ID,
            # even across power loss. A pre-exchange staging marker is retryable.
            archive.mkdir(mode=0o700, exist_ok=True)
            marker = archive / project
            try:
                with marker.open("xb") as out:
                    os.fsync(out.fileno())
            except FileExistsError:
                if marker.is_symlink() or not marker.is_file() or marker.stat().st_size != 0:
                    raise ValueError("Conflicting archive destination") from None
            fd = os.open(catalog.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                if catalog.selected() == project:
                    (catalog.root / ".selected").unlink()
                os.fsync(fd)
                dest = os.open(archive, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(dest)
                    name = project.encode("ascii")
                    if _rename(fd, name, dest, name, 2):  # renameat2(RENAME_EXCHANGE)
                        error = ctypes.get_errno()
                        raise OSError(error, os.strerror(error))
                    os.fsync(dest)
                    os.fsync(fd)
                finally:
                    os.close(dest)
            finally:
                os.close(fd)
    except WorkspaceError as exc:
        if exc.code != "project_missing":
            raise
        # Check the head on replay; an old archive request must still conflict.
        with archived_catalog(catalog).store(project, selected=False) as store:
            store.current(revision)
    return {"project": project, "revision": revision, "archived": True}


def archived_catalog(catalog):
    from gcb.projects import Projects

    class ArchiveView(Projects):
        def __init__(self):
            self.root = catalog.root / ".archived"
            self.record = catalog.record

        def locked(self):
            return catalog.locked()

    return ArchiveView()


def export_source(catalog, project, revision):
    from gcb.errors import WorkspaceError

    try:
        return catalog.export(project, revision, selected=False)
    except WorkspaceError as exc:
        if exc.code != "project_missing":
            raise
    return archived_catalog(catalog).export(project, revision, selected=False)


def result_action(parts, result_root, sink=None):
    import fcntl
    from gcb.linuxfs import check_task_parent

    op, project = parts[:2]
    check_task_parent(result_root)
    root_fd = os.open(result_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(root_fd, fcntl.LOCK_EX)
        project_dir = result_root / project
        if project_dir.is_symlink():
            raise ValueError("Invalid result directory")
        if op == "clean-cache":
            cache = project_dir / "cache"
            if cache.is_symlink():
                raise ValueError("Invalid cache directory")
            entries = list(cache.iterdir()) if cache.is_dir() else []
            if any(not re.fullmatch(DIGEST + r"\.tar", p.name) or not p.is_file() or p.is_symlink() for p in entries):
                raise ValueError("Unexpected project cache entry")
            for path in entries:
                path.unlink()
            if entries:
                sync_directory(cache)
            return {"project": project, "removed_cache_entries": len(entries)}
        revision, run_id = int(parts[2]), parts[3]
        run_dir = project_dir / run_id
        manifest = run_dir / "manifest.json"
        if run_dir.is_symlink() or manifest.is_symlink() or not manifest.is_file():
            raise ValueError("Missing or invalid result manifest")
        with manifest.open("rb") as stream:
            raw = stream.read(2 * 1024**2 + 1)
        if len(raw) > 2 * 1024**2:
            raise ValueError("Result manifest too large")
        meta = json.loads(raw)
        if ((meta.get("project"), meta.get("revision"), meta.get("run_id")) != (project, revision, run_id)
                or type(meta.get("revision")) is not int or not re.fullmatch(DIGEST, meta.get("snapshot_sha256", ""))):
            raise ValueError("Result manifest belongs to a different project, revision or run")
        artifact = run_dir / "artifact.zip"
        if artifact.is_symlink() or artifact.exists() and not artifact.is_file():
            raise ValueError("Invalid result file")
        if op == "clean-artifact":
            existed = artifact.exists()
            artifact.unlink(missing_ok=True)
            sync_directory(run_dir)
            return {"project": project, "revision": revision, "run_id": run_id, "removed_artifact": existed}
        length = meta.get("artifact_bytes")
        if type(length) is not int or not 0 < length <= ARTIFACT_LIMIT or artifact.stat().st_size != length:
            raise ValueError("Missing artifact or invalid artifact length")
        with artifact.open("rb") as stream:
            if sink is not None:
                sha = hashlib.file_digest(stream,"sha256").hexdigest()
                if sha != meta.get("artifact_sha256"):
                    raise ValueError("Artifact digest mismatch")
                write_file_frame(sink," ".join(parts),stream,length,sha)
                return
            data = stream.read(length + 1)
        if len(data) != length or hashlib.sha256(data).hexdigest() != meta.get("artifact_sha256"):
            raise ValueError("Artifact does not match controller manifest")
        return data
    finally:
        os.close(root_fd)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exchange(parts, source, sink, *, project_root=PROJECT_ROOT, result_root=RESULT_ROOT):
    from gcb.project_tree import ZIP_LIMIT
    from gcb.projects import Projects

    identity = request_id(parts)
    op, project = parts[:2]
    if op in ("import", "archive", "export"):
        catalog = Projects(project_root, lambda action, revision: print(f"{action} revision={revision}", file=sys.stderr))
        if op == "import":
            data = read_frame(source, identity, ZIP_LIMIT)
            result = catalog.create(project, data)
            result["zip_sha256"] = hashlib.sha256(data).hexdigest()
        elif op == "export":
            from gcb.errors import WorkspaceError
            with tempfile.TemporaryFile(dir=project_root) as out:
                try:
                    receipt = catalog.write_export(project,int(parts[2]),out,selected=False)
                except WorkspaceError as exc:
                    if exc.code != "project_missing":
                        raise
                    receipt = archived_catalog(catalog).write_export(project,int(parts[2]),out,selected=False)
                write_file_frame(sink,identity,out,receipt["bytes"],receipt["zip_sha256"])
                return
        else:
            result = archive_project(catalog, project, int(parts[2]))
    else:
        if op == "artifact":
            return result_action(parts,result_root,sink)
        result = result_action(parts, result_root)
    if isinstance(result, dict):
        result = json.dumps(result, separators=(",", ":")).encode("ascii")
        identity = "receipt " + identity
    write_frame(sink, identity, result)


if __name__ == "__main__":
    exchange(sys.argv[1:], sys.stdin.buffer, sys.stdout.buffer)
