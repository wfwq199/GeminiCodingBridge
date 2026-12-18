"""Controller-owned command results. The worker can write only the fixed exchange files."""
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path

from . import capacity
from .config import RESULT_ROOT as ROOT
from .errors import WorkspaceError
from .project_tree import project_zip, read_zip
from .projects import project_name, revision_digest
from .task_storage import digest, encode_record
from .workspace import component_valid

SUPPLY_ID = Path("/opt/gcb-p43c-runtime/SUPPLY_ID")
PROCESSING_LOCK = Path("/opt/gcb-p53/app/deploy/p53/processing.lock")


def cache_key(tree, supply_id):
    manifests = {}
    for path, raw in tree.items():
        name = Path(path).name.lower()
        if raw is not None and (name in {"package-lock.json", "npm-shrinkwrap.json", "package.json",
                                         "pyproject.toml", "pipfile.lock", "uv.lock"}
                                or name.endswith((".txt", ".lock", ".in"))):
            manifests[path] = digest(raw)
    return digest(encode_record([supply_id, manifests]))


def check_worker_zip(path, entry_limit):
    # The fixed writer produces single-disk ZIP_STORED files without comments or ZIP64.
    # Bound central-directory allocation before letting ZipFile inspect worker bytes.
    with path.open("rb") as stream:
        size = path.stat().st_size
        if size < 22:
            raise ValueError("Incomplete captured ZIP")
        stream.seek(-22, os.SEEK_END)
        magic, disk, start_disk, local, total, length, start, comment = struct.unpack("<4s4H2IH", stream.read(22))
        if (magic != b"PK\x05\x06" or disk or start_disk or comment or local != total or total > entry_limit
                or length > max(2 * 1024**2, entry_limit * (2048 + 46)) or start + length != size - 22):
            raise ValueError("Invalid captured ZIP directory")
        stream.seek(start)
        for _ in range(total):
            header = stream.read(46)
            if len(header) != 46 or header[:4] != b"PK\x01\x02" or header[10:12] != b"\x00\x00":
                raise ValueError("Unsupported captured ZIP record or compression")
            names, extra, comments = struct.unpack_from("<HHH", header, 28)
            if not 1 <= names <= 2048 or extra or comments:
                raise ValueError("Unexpected captured ZIP metadata")
            stream.seek(names, os.SEEK_CUR)
        if stream.tell() != size - 22:
            raise ValueError("Unexpected captured ZIP entry count")


def verify_artifact(path):
    if path.stat().st_size > capacity.BUILD_ZIP:
        raise ValueError("artifact ZIP exceeds configured limit")
    check_worker_zip(path, capacity.BUILD_ENTRIES)
    with zipfile.ZipFile(path) as archive:
        items = archive.infolist()
        if len(items) > capacity.BUILD_ENTRIES or sum(i.file_size for i in items) > capacity.BUILD:
            raise ValueError("artifact exceeds file or size limit")
        entries, kinds = set(), {}
        for item in items:
            parts = item.filename.removesuffix("/").split("/")
            directory = item.is_dir()
            kind = stat.S_IFMT(item.external_attr >> 16)
            if (len(parts) > 32 or not all(component_valid(p) and p != ".." for p in parts)
                    or any(p.casefold() in {"node_modules", ".deps", ".git", ".env"} or p.casefold().startswith(".env.") for p in parts)
                    or item.orig_filename != item.filename or item.flag_bits & 1 or item.compress_size != item.file_size
                    or kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG)):
                raise ValueError("invalid artifact path or type")
            name = "/".join(parts)
            if name in entries:
                raise ValueError("duplicate artifact entry")
            entries.add(name)
            for depth in range(1, len(parts) + 1):
                prefix = "/".join(parts[:depth])
                expected = (prefix, directory or depth < len(parts))
                if kinds.setdefault(prefix.casefold(), expected) != expected:
                    raise ValueError("conflicting artifact paths")
        if archive.testzip() is not None:
            raise ValueError("artifact CRC mismatch")
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


class CommandResults:
    def __init__(self, projects, root=ROOT):
        from .linuxfs import check_task_parent

        check_task_parent(root)
        self.root = root
        self.projects = projects
        self.supply = SUPPLY_ID.read_text("ascii").strip()
        if not re.fullmatch("[0-9a-f]{64}", self.supply):
            raise ValueError("Invalid development supply ID")
        if capacity.ENABLED:
            lock = PROCESSING_LOCK.read_bytes()
            self.supply = digest(encode_record([self.supply,digest(lock)]))

    @contextmanager
    def locked(self):
        import fcntl

        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def location(self, project, run_id):
        project_name(project)
        if not re.fullmatch("[0-9a-f]{32}", run_id):
            raise WorkspaceError("invalid_arguments")
        return self.root / project / run_id

    def manifest(self, project, run_id):
        path = self.location(project, run_id) / "manifest.json"
        if not path.is_file():
            raise WorkspaceError("run_result_missing")
        result = json.loads(path.read_bytes())
        if result["project"] != project or result["run_id"] != run_id:
            raise WorkspaceError("task_drift")
        return result

    def execute(self, job, row, files, stdin, cancel, target, relative=()):
        output = self.location(row["project"], row["run_id"])
        if shutil.disk_usage(self.root).free < 1536 * 1024**2:
            raise WorkspaceError("storage_low")
        output.parent.mkdir(mode=0o700, exist_ok=True)
        key = cache_key(files, self.supply)
        with capacity.reserve(self.root, 2*(capacity.BUILD_ZIP+capacity.SOURCE_ZIP+128*capacity.MIB)), tempfile.TemporaryDirectory(dir=output.parent, prefix=".run-") as tmp:
            stage = Path(tmp)
            exchange = stage / "output"
            exchange.mkdir(mode=0o700)
            cache = None
            if row["target"]["reuse_cache"]:
                with self.locked():
                    cached = output.parent / "cache" / (key + ".tar")
                    if cached.is_file():
                        cache = stage / "input.tar"
                        os.link(cached, cache)
            result = job.run("run_command", files, stdin, cancel, target=target, exchange=exchange,
                             cache=cache, relative=relative)
            result.update(cache_hit=cache is not None, supply_id=self.supply)
            sources = exchange / "sources.zip"
            artifact = exchange / "artifact.zip"
            cached = exchange / "cache.tar"
            if result.get("capture_state") == "captured":
                try:
                    check_worker_zip(sources, capacity.ENTRIES)
                    tree, omitted = read_zip(sources.read_bytes())
                    if omitted:
                        raise ValueError("unexpected excluded files in captured sources")
                    changed = len([p for p in files.keys() | tree.keys()
                                   if p not in files or p not in tree or files[p] != tree[p]])
                    result.update(source_changes=changed)
                    if changed:
                        # Only validated, canonical source bytes can later enter an edit transaction.
                        sources.write_bytes(project_zip(tree))
                        result["source_zip_sha256"] = digest(sources.read_bytes())
                    else:
                        sources.unlink()
                    if artifact.exists():
                        if changed or result["state"] != "succeeded":
                            artifact.unlink()
                            result["artifact_state"] = "requires_clean_successful_build"
                        else:
                            result["artifact_sha256"] = verify_artifact(artifact)
                            result["artifact_bytes"] = artifact.stat().st_size
                    if cached.exists() and result["state"] == "succeeded" and cache_key(tree, self.supply) == key:
                        directory = output.parent / "cache"
                        with self.locked():
                            directory.mkdir(mode=0o700, exist_ok=True)
                            dest = directory / (key + ".tar")
                            # An empty POSIX tar starts with an all-zero block. Dropping it also
                            # reflects intentional removal of all installed dependencies.
                            with cached.open("rb") as stream:
                                populated = any(stream.read(512))
                            if populated:
                                cached.replace(dest)
                            else:
                                dest.unlink(missing_ok=True)
                except (ValueError, WorkspaceError, zipfile.BadZipFile, OSError, RuntimeError) as exc:
                    result.update(state="error", error="capture_validation_failed",
                                  capture_error=str(exc)[:400], artifact_state="unavailable")
                    # A validated source snapshot remains available even if build artifact validation fails.
                    if "source_zip_sha256" not in result:
                        sources.unlink(missing_ok=True)
                        result["capture_state"] = "unavailable"
                    artifact.unlink(missing_ok=True)
            cached.unlink(missing_ok=True)
            meta = {k: row[k] for k in ("project", "run_id", "revision", "snapshot_sha256", "owner")}
            receipt = {k: v for k, v in row.items() if k not in ("owner", "key", "request")}
            meta.update(result)
            meta["receipt"] = receipt | result
            (exchange / "manifest.json").write_bytes(encode_record(meta))
            exchange.rename(output)
            return result

    def candidate(self, project, run_id):
        meta = self.manifest(project, run_id)
        if not meta.get("source_zip_sha256"):
            raise WorkspaceError("run_result_missing")
        raw = (self.location(project, run_id) / "sources.zip").read_bytes()
        if digest(raw) != meta["source_zip_sha256"]:
            raise WorkspaceError("task_drift")
        tree, _ = read_zip(raw)
        return meta, tree

    def review(self, project, run_id, path, offset):
        meta, candidate = self.candidate(project, run_id)
        with self.projects.store(project) as store:
            origin = store.revisions[meta["revision"]]
            if revision_digest(origin) != meta["snapshot_sha256"]:
                raise WorkspaceError("task_drift")
            base = store.read_revision(origin)
        result = {"project": project, "run_id": run_id, "base_revision": meta["revision"]}
        changed = sorted(p for p in base.keys() | candidate.keys()
                         if p not in base or p not in candidate or base[p] != candidate[p])
        if path is None:
            result["changes"] = [{"path": p, "change": "added" if p not in base else "deleted" if p not in candidate
                                  else "modified"} for p in changed[offset:offset+16]]
            result["next_offset"] = offset + 16 if offset + 16 < len(changed) else None
        else:
            if path not in changed:
                raise WorkspaceError("path_missing")
            more = False
            for label, tree in (("before", base), ("after", candidate)):
                if path not in tree or tree[path] is None:
                    result[label] = {"kind": "directory" if path in tree else "absent"}
                else:
                    source = tree[path].decode("utf8")
                    result[label] = {"kind": "file", "text": source[offset:offset+1024], "characters": len(source)}
                    more |= len(source) > offset + 1024
            result["next_offset"] = offset + 1024 if more else None
        return result

    def apply(self, project, run_id, revision):
        meta, tree = self.candidate(project, run_id)
        if revision != meta["revision"]:
            raise WorkspaceError("edit_conflict")
        with self.projects.store(project) as store:
            head, _ = store.opened(revision)
            if revision_digest(head) != meta["snapshot_sha256"]:
                raise WorkspaceError("edit_conflict")
            new = store.commit(tree, "edit_tree")
        return {"project": project, "run_id": run_id, "revision": new["revision"], "base_revision": revision}
