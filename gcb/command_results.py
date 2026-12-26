"""Controller-owned command results. The worker can write only the fixed exchange files."""
import hashlib
import json
import logging
import os
import re
import stat
import struct
import zipfile
from contextlib import contextmanager
from pathlib import Path

from . import capacity
from .config import RESULT_ROOT as ROOT
from .errors import WorkspaceError
from .project_tree import project_zip, read_zip
from .projects import PROJECT_ID, project_name, reclaim_scratch, revision_digest, scratch
from .run_binding import public_receipt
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


def changed_paths(base, candidate):
    return sorted(p for p in base.keys() | candidate.keys()
                  if p not in base or p not in candidate or base[p] != candidate[p])


def describe_changes(paths, base, candidate):
    return [{"path": p, "change": "added" if p not in base else "deleted" if p not in candidate else "modified"}
            for p in paths]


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
            yield fd
        finally:
            os.close(fd)

    def location(self, project, run_id):
        project_name(project)
        if not re.fullmatch("[0-9a-f]{32}", run_id):
            raise WorkspaceError("invalid_arguments")
        return self.root / project / run_id

    def manifest(self, project, run_id, owner):
        path = self.location(project, run_id) / "manifest.json"
        try:
            result = json.loads(path.read_bytes())
        except FileNotFoundError:
            raise WorkspaceError("run_result_missing") from None
        if result["project"] != project or result["run_id"] != run_id:
            raise WorkspaceError("task_drift")
        if result["owner"] != owner:
            raise WorkspaceError("run_missing")
        return result

    @staticmethod
    def _take_cache(path, stage):
        # One command runs at a time. Only a new successful capture can put
        # the cache back, even if this process exits during the command.
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(mode):
            raise WorkspaceError("task_drift")
        return path.rename(stage / "input.tar")

    def clean_scratch(self):
        from .linuxfs import DIRECTORY, UNSAFE_ATTRIBUTES, entries, open_child

        def check(fd):
            allowed = {"input.tar": 0, "cache.tar": 0, "retired.tar": 0, "sources.zip": 0,
                       "artifact.zip": 0, "output": DIRECTORY}
            files = dict(entries(fd))
            if files.get("input.tar") == UNSAFE_ATTRIBUTES:
                # Earlier releases linked the project cache into the command's private input.
                info = os.stat("input.tar", dir_fd=fd, follow_symlinks=False)
                with open_child(parent, None, "cache", True) as (cache, _, _):
                    if stat.S_ISREG(info.st_mode) and any(
                        re.fullmatch(r"[a-f0-9]{64}\.tar", name) and
                        os.path.samestat(info, os.stat(name, dir_fd=cache, follow_symlinks=False))
                        for name in os.listdir(cache)
                    ):
                        del files["input.tar"]
            if not files.items() <= allowed.items():
                raise WorkspaceError("task_drift")
            if "output" in files:
                with open_child(fd, None, "output", True) as (output, _, _):
                    if not dict(entries(output)).items() <= {"manifest.json": 0, "sources.zip": 0,
                                                             "artifact.zip": 0}.items():
                        raise WorkspaceError("task_drift")

        with self.locked() as root:
            for name, kind in entries(root):
                if kind != DIRECTORY or not re.fullmatch(PROJECT_ID, name):
                    continue
                try:
                    with open_child(root, None, name, True) as (parent, _, _):
                        reclaim_scratch(parent, ".run-", check)
                except OSError:
                    logging.getLogger(__name__).warning("Run cleanup deferred for %s", name, exc_info=True)

    def execute(self, job, row, files, stdin, cancel, target, relative=()):
        output = self.location(row["project"], row["run_id"])
        output.parent.mkdir(mode=0o700, exist_ok=True)
        key = cache_key(files, self.supply)
        budget = 2 * (capacity.BUILD_ZIP + capacity.SOURCE_ZIP + 128 * capacity.MIB)
        with (capacity.reserve(self.root, budget, minimum_free=1536 * capacity.MIB),
              scratch(output.parent, ".run-") as stage):
            # Only verified outputs enter the published directory. Cache files
            # stay in scratch even if updating the dependency cache fails.
            verified = stage / "output"
            verified.mkdir(mode=0o700)
            cache = None
            if target["reuse_cache"]:
                dest = output.parent / "cache" / (key + ".tar")
                try:
                    with self.locked():
                        cache = self._take_cache(dest, stage)
                except (OSError, WorkspaceError):
                    logging.warning("Cache input unavailable for %s", row["run_id"], exc_info=True)
                    return dict(state="error", error="cache_input_unavailable", command_started=False,
                                capture_state="unavailable",
                                next="Command did not start. Fix the cache or use a new key with reuse_cache=false.")
            worker = job.run("run_command", files, stdin, cancel, target=target, exchange=stage,
                             cache=cache, relative=relative)
            result = worker | dict(cache_hit=cache is not None, supply_id=self.supply)
            if result.get("capture_state") == "captured":
                sources = stage / "sources.zip"
                artifact = stage / "artifact.zip"
                try:
                    check_worker_zip(sources, capacity.ENTRIES)
                    tree, omitted = read_zip(sources.read_bytes())
                    if omitted:
                        raise ValueError("unexpected excluded files in captured sources")
                    changed = changed_paths(files, tree)
                    result["source_changes"] = len(changed)
                    if changed:
                        result["source_change_preview"] = describe_changes(changed[:4], files, tree)
                        # Only validated, canonical source bytes can later enter an edit transaction.
                        sources.write_bytes(project_zip(tree))
                        sha = digest(sources.read_bytes())
                        sources.rename(verified / sources.name)
                        result["source_zip_sha256"] = sha
                    if result["artifact_state"] == "captured":
                        if changed or result["state"] != "succeeded":
                            result["artifact_state"] = "requires_clean_successful_build"
                        else:
                            sha = verify_artifact(artifact)
                            size = artifact.stat().st_size
                            artifact.rename(verified / artifact.name)
                            result.update(artifact_sha256=sha, artifact_bytes=size)
                except (ValueError, WorkspaceError, zipfile.BadZipFile, OSError, RuntimeError) as exc:
                    result.update(state="error", error="capture_validation_failed",
                                  capture_error=str(exc)[:400], artifact_state="unavailable")
                    # A validated source snapshot remains available even if build artifact validation fails.
                    if "source_zip_sha256" not in result:
                        result["capture_state"] = "unavailable"
                else:
                    if result["state"] == "succeeded" and target["reuse_cache"] and cache_key(tree, self.supply) == key:
                        cached = stage / "cache.tar"
                        try:
                            with cached.open("rb") as stream:
                                populated = any(stream.read(512))
                            if populated:
                                with self.locked():
                                    dest.parent.mkdir(mode=0o700, exist_ok=True)
                                    cached.replace(dest)
                        except OSError:
                            result["cache_warning"] = "Dependency cache was not saved."
            meta = {k: row[k] for k in ("project", "run_id", "revision", "snapshot_sha256", "owner")}
            meta.update(result)
            meta["receipt"] = public_receipt(row) | result
            try:
                (verified / "manifest.json").write_bytes(encode_record(meta))
                verified.rename(output)
            except OSError:
                logging.exception("Command result not published for %s", row["run_id"])
                return worker | dict(state="error", error="run_result_publish_failed",
                                     capture_state="unavailable", artifact_state="unavailable",
                                     next="Outputs were not saved. Check storage and any side effects before retrying.")
            return result

    def candidate(self, project, run_id, owner):
        meta = self.manifest(project, run_id, owner)
        if not meta.get("source_zip_sha256"):
            raise WorkspaceError("run_result_missing")
        raw = (self.location(project, run_id) / "sources.zip").read_bytes()
        if digest(raw) != meta["source_zip_sha256"]:
            raise WorkspaceError("task_drift")
        tree, _ = read_zip(raw)
        return meta, tree

    def review(self, project, run_id, path, offset, *, owner):
        meta, candidate = self.candidate(project, run_id, owner)
        with self.projects.store(project, selected=False) as store:
            origin = store.revisions[meta["revision"]]
            if revision_digest(origin) != meta["snapshot_sha256"]:
                raise WorkspaceError("task_drift")
            base = store.opened()[1] if origin is store.revisions[-1] else store.read_revision(origin)
        result = {"project": project, "run_id": run_id, "base_revision": meta["revision"]}
        changed = changed_paths(base, candidate)
        if path is None:
            result["changes"] = describe_changes(changed[offset:offset+16], base, candidate)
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

    def apply(self, project, run_id, revision, *, owner):
        meta, tree = self.candidate(project, run_id, owner)
        if revision != meta["revision"]:
            raise WorkspaceError("edit_conflict")
        with self.projects.store(project, selected=False) as store:
            head, _ = store.opened(revision)
            if revision_digest(head) != meta["snapshot_sha256"]:
                raise WorkspaceError("edit_conflict")
            new = store.commit(tree, "edit_tree")
        return {"project": project, "run_id": run_id, "revision": new["revision"], "base_revision": revision}
