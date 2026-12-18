"""Local single-owner catalog. Project IDs never refer to operator filesystem paths."""
import hashlib
import io
import zipfile
import os
import re
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from . import capacity
from .errors import WorkspaceError
from .project_tree import LIMITS, TreeStore, apply_edits, write_project_zip, read_zip
from .task_storage import canonical_parts, digest, encode_record
from .workspace import component_valid

PROJECT_ID = r"^[a-z][a-z0-9-]{0,39}$"
ROOT = Path("/var/lib/gcb-p43b-projects")


def project_name(name):
    if not isinstance(name, str) or not re.fullmatch(PROJECT_ID, name) or not component_valid(name):
        raise WorkspaceError("invalid_arguments")
    return name


def revision_digest(record):
    value = record["files"]
    if record.get("attachments"):
        value = [value, record["attachments"]]
    return digest(encode_record(value))


class Projects:
    def __init__(self, root, record):
        from .linuxfs import check_task_parent
        check_task_parent(root)
        self.root = root
        self.record = record

    @contextmanager
    def locked(self):
        import fcntl
        # Separate open file descriptions also serialize the operator ZIP utility with MCP.
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield fd
        finally:
            os.close(fd)

    def names(self):
        return sorted(p.name for p in self.root.iterdir() if re.fullmatch(PROJECT_ID, p.name) and p.is_dir())

    def selected(self):
        marker = self.root / ".selected"
        return marker.read_text("ascii") if marker.exists() else None

    def _select(self, project, fd):
        marker = self.root / ".select-pending"
        with marker.open("w", encoding="ascii") as stream:
            stream.write(project)
            stream.flush()
            os.fsync(stream.fileno())
        marker.replace(self.root / ".selected")
        os.fsync(fd)

    def listing(self):
        with self.locked():
            return {"selected": self.selected(), "projects": self.names()}

    def create(self, project, archive=None, *, imported=None):
        project_name(project)
        base, omitted = ({}, 0) if archive is None else read_zip(archive)
        if imported is not None:
            base, attachments, upload_id, link_objects = imported
        with self.locked() as fd:
            dest = self.root / project
            if dest.exists():
                raise WorkspaceError("project_exists")
            if len(self.names()) >= capacity.PROJECTS:
                raise WorkspaceError("edit_limit")
            with tempfile.TemporaryDirectory(prefix=".import-", dir=self.root) as temp:
                stage = Path(temp) / "project"
                stage.mkdir(mode=0o700)
                with capacity.reserve(stage,capacity.SOURCE_ZIP), (stage / "base.zip").open("xb") as output:
                    write_project_zip(base, output)
                    if output.tell() > capacity.SOURCE_ZIP:
                        raise WorkspaceError("edit_limit")
                    output.flush()
                    os.fsync(output.fileno())
                initial = {}
                if imported is not None:
                    link_objects(stage / "blobs")
                    initial = dict(initial_attachments=attachments, upload_id=upload_id)
                with closing(TreeStore(stage / "history", base, self.record, LIMITS, **initial)) as store:
                    revision = store.revisions[-1]["revision"]
                stage.rename(dest)
                os.fsync(fd)
            if archive is None:
                self._select(project, fd)
            return {"project": project, "revision": revision, "entries": len(base), "omitted": omitted,
                    "selected": self.selected()}

    def select(self, project):
        project_name(project)
        with self.locked() as fd, closing(self._open_store(project)) as store:
            revision = store.revisions[-1]["revision"]
            if self.selected() != project:
                self._select(project, fd)
            return {"selected": project, "revision": revision}

    def _open_store(self, project):
        # Caller holds the catalog lock and has validated the project ID.
        root = self.root / project
        if not root.is_dir():
            raise WorkspaceError("project_missing")
        history = root / "history"
        # Only create() initializes a journal. An existing project must already have r0.
        if not (history / TreeStore._filename(0)).is_file():
            raise WorkspaceError("task_drift")
        return TreeStore.from_archive(history, (root / "base.zip").read_bytes(), self.record)

    @contextmanager
    def store(self, project, *, selected=True):
        project_name(project)
        with self.locked():
            if selected:
                current = self.selected()
                if current != project:
                    raise WorkspaceError("project_selection", hint="no_project" if current is None else None)
            with closing(self._open_store(project)) as store:
                yield store

    def revision(self, project):
        with self.store(project, selected=False) as store:
            return store.revisions[-1]["revision"]

    def info(self, project):
        with self.store(project) as store:
            head = store.revisions[-1]
            return {"project": project, "revision": head["revision"], "base_id": store.base_id,
                    "limits": {"entries": LIMITS.max_files, "bytes": LIMITS.max_bytes,
                               "revisions": LIMITS.max_revisions}, "operation": head["operation"]}

    def listing_files(self, project, path, cursor, limit, revision):
        if path != ".":
            canonical_parts(path, file=False)
        with self.store(project) as store:
            head, tree = store.opened(revision)
            if path != "." and tree.get(path, False) is not None:
                raise WorkspaceError("path_missing")
            prefix = "" if path == "." else path + "/"
            names = sorted(p for p in tree if p.startswith(prefix) and "/" not in p[len(prefix):])
            page = names[cursor:cursor + limit]
            return {"project": project, "revision": head["revision"],
                    "entries": [{"path": p, "kind": "directory" if tree[p] is None else "file"} for p in page],
                    "next_cursor": cursor + len(page) if cursor + len(page) < len(names) else None}

    def read(self, project, method, *args):
        with self.store(project) as store:
            head = store.revisions[-1]
            if method == "search_code" and head["files"].get(args[1], False) is None:
                prefix = args[1] + "/"
                if not any(raw is not None and path.startswith(prefix) for path, raw in head["files"].items()):
                    return {"project": project, "revision": head["revision"], "matches": [], "truncated": False}
            with store.view(head) as view:
                result = getattr(view, method)(*args)
            return result | {"revision": head["revision"], "project": project}

    def edit(self, project, revision, operations):
        with self.store(project) as store:
            _, tree = store.opened(revision)
            apply_edits(tree, operations)
            head = store.commit(tree, "edit_tree")
            return {"project": project, "revision": head["revision"], "applied": len(operations)}

    def history(self, project):
        with self.store(project) as store:
            return {"project": project, "revisions": [{k: r[k] for k in ("revision", "operation", "target")}
                                                       for r in store.revisions.headers]}

    def changes(self, project, revision, base, cursor):
        with self.store(project) as store:
            if not 0 <= base <= revision < len(store.revisions):
                raise WorkspaceError("edit_conflict")
            previous, current = store.revisions[base], store.revisions[revision]
            old = previous["files"] | previous.get("attachments", {})
            new = current["files"] | current.get("attachments", {})
            names = sorted(p for p in old.keys() | new.keys()
                           if p not in old or p not in new or old[p] != new[p])
            page = names[cursor:cursor + 24]
            return {"project": project, "revision": revision, "base_revision": base,
                    "changes": [{"path": p, "change": "added" if p not in old else "removed" if p not in new else "modified"}
                                for p in page],
                    "next_cursor": cursor + len(page) if cursor + len(page) < len(names) else None}

    def rollback(self, project, revision, target):
        with self.store(project) as store:
            head, _ = store.opened(revision)
            if not 0 <= target < head["revision"]:
                raise WorkspaceError("edit_conflict")
            restored = store.revisions[target]
            tree = store.read_revision(restored)
            record = store.commit(tree, "rollback_changes", target=target, attachments=restored.get("attachments", {}))
            return {"project": project, "revision": record["revision"], "restored_revision": target}

    def snapshot(self, project, revision, action, target):
        with self.store(project) as store:
            head, tree = store.opened(revision)
            if action == "run_command":
                cwd = target["cwd"]
                if cwd != ".":
                    canonical_parts(cwd, file=False)
                    if tree.get(cwd, False) is not None:
                        raise WorkspaceError("command_arguments")
                if target["artifact_dir"] is not None:
                    directory = target["artifact_dir"]
                    canonical_parts(directory, file=False)
                    if any(p == directory or p.startswith(directory + "/") for p in tree):
                        raise WorkspaceError("artifact_source_overlap")
                return head, tree, store.base_id
            if target != ".":
                canonical_parts(target, file=False)
            if target == "." or target in tree and tree[target] is None:
                valid = action == "test_project"
            else:
                valid = target in tree and target.endswith(".py")
            if not valid:
                raise WorkspaceError("project_target")
            return head, tree, store.base_id

    def export(self, project, revision, *, selected=True):
        out = io.BytesIO()
        receipt = self.write_export(project,revision,out,selected=selected)
        return out.getvalue(), receipt

    def write_export(self, project, revision, out, *, selected=True, shared_source=False):
        with self.store(project, selected=selected) as store:
            if not 0 <= revision < len(store.revisions):
                raise WorkspaceError("edit_conflict")
            record = store.revisions[revision]
            assets_size = sum(i["bytes"] for i in record.get("attachments",{}).values() if i["relative"])
            with capacity.reserve(self.root,capacity.SOURCE_ZIP + assets_size):
                return self._write_export(project, revision, out, store, record, shared_source=shared_source)

    def _write_export(self, project, revision, out, store, record, *, shared_source=False):
        from .attachments import asset_text

        tree = store.opened(revision)[1] if record is store.revisions[-1] else store.read_revision(record)
        write_project_zip(tree, out)
        assets = {k:v for k,v in record.get("attachments",{}).items() if v["relative"]}
        if assets:
            with zipfile.ZipFile(out, "a") as archive:
                for name, item in sorted(assets.items()):
                    path = self.root / project / "blobs" / item["sha256"]
                    if shared_source:
                        # Older revisions could contain denied text as a relative asset.
                        asset_text(name, path, item["bytes"])
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    sha = hashlib.sha256()
                    with path.open("rb") as src, archive.open(info, "w") as dest:
                        while data := src.read(capacity.MIB):
                            dest.write(data)
                            sha.update(data)
                    if sha.hexdigest() != item["sha256"]:
                        raise WorkspaceError("task_drift")
        size = out.tell()
        out.seek(0)
        return {"project":project,"revision":revision,"bytes":size,"snapshot_sha256":revision_digest(record),
                "zip_sha256":hashlib.file_digest(out,"sha256").hexdigest()}
