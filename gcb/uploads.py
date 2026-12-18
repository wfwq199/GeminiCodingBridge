"""HTTPS intake. A durable offset is advanced only after the bytes have reached disk."""

import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import threading
import time
import uuid
import zipfile
from contextlib import closing, contextmanager
from pathlib import Path

from . import capacity as cap
from .attachments import (
    asset_text,
    checked_file,
    raw_path,
    read_member,
    sha_file,
    unpack,
    validate_layout,
    zip_members,
)
from .errors import WorkspaceError
from .project_tree import TreeStore
from .projects import project_name
from .task_storage import canonical_parts, sync_dir
from .workspace import safe_text


class Uploads:
    def __init__(self, deliveries):
        self.projects = deliveries.projects
        self.root = self.projects.root / ".uploads"
        self.root.mkdir(mode=0o700, exist_ok=True)
        self.objects = self.root / "objects"
        self.objects.mkdir(mode=0o700, exist_ok=True)
        self.origin = deliveries.origin
        self.owner = deliveries.runs.owner
        self.key = deliveries.secret
        self.lock = threading.RLock()
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, project TEXT NOT NULL, owner TEXT NOT NULL, revision INTEGER,
                    expires INTEGER NOT NULL, manifest TEXT, receipt TEXT, detail TEXT, applied_as TEXT);
                CREATE TABLE IF NOT EXISTS files (
                    task TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE, idx INTEGER NOT NULL,
                    name TEXT NOT NULL, size INTEGER NOT NULL, sha TEXT NOT NULL, offset INTEGER NOT NULL,
                    done INTEGER NOT NULL, PRIMARY KEY(task,idx));
            """)
        self.clean(recover=True)

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.root / "uploads.sqlite3")) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db

    def clean(self, recover=False):
        with self.lock, self.db() as db:
            if recover:
                candidates = list(
                    db.execute(
                        "SELECT DISTINCT project FROM tasks WHERE receipt IS NULL AND manifest IS NOT NULL"
                    )
                )
                for (project,) in candidates:
                    pins = self.projects.root / project / "blobs"
                    if pins.is_dir():
                        with self.projects.store(project, selected=False) as store:
                            self.prune_pins(pins, store)
                with self.projects.locked():
                    for temp in self.projects.root.glob(".import-*"):
                        if (temp / "project" / "blobs").is_dir():
                            shutil.rmtree(temp)
            self.expire_staging(db)
            active = {
                r[0]
                for r in db.execute("SELECT id FROM tasks WHERE manifest IS NOT NULL AND receipt IS NULL")
            }
            for p in self.root.iterdir():
                if (
                    re.fullmatch("[0-9a-f]{32}", p.name)
                    and p.name not in active
                    or p.name.startswith(".unpack-")
                ):
                    shutil.rmtree(p)
            # Objects are pinned by a committed project link (including archived projects).
            for p in self.objects.iterdir():
                if p.stat().st_nlink == 1:
                    p.unlink()

    def expire_staging(self, db):
        # The upload lock excludes writes and imports. Commit before unlinking so a
        # crash leaves only an orphan directory for the normal cleanup to remove.
        expired = db.execute("DELETE FROM tasks WHERE expires<=? RETURNING id", (int(time.time()),)).fetchall()
        db.commit()
        for (task,) in expired:
            directory = self.root / task
            if directory.is_dir():
                shutil.rmtree(directory)

    @staticmethod
    def prune_pins(directory, store, created=None):
        stale = {obj.name for obj in directory.iterdir()} if created is None else set(created)
        for revision in reversed(store.revisions):
            stale.difference_update(item["sha256"] for item in revision.get("attachments", {}).values())
            if not stale:
                return
        # Never prune from stale in-memory history after an uncertain commit.
        store._check_head()
        for name in stale:
            (directory / name).unlink()

    def ticket(self, task):
        return hmac.digest(self.key, ("upload-v1:" + self.owner + ":" + task).encode(), "sha256").hex()

    def task(self, db, task):
        row = db.execute(
            "SELECT * FROM tasks WHERE id=? AND owner=? AND expires>?", (task, self.owner, int(time.time()))
        ).fetchone()
        if row is None:
            raise WorkspaceError("upload_missing")
        return row

    def create(self, project, revision, hours):
        project_name(project)
        if revision is None:
            with self.projects.locked():
                if (self.projects.root / project).exists():
                    raise WorkspaceError("project_exists")
        else:
            with self.projects.store(project) as store:
                store.opened(revision)
        with self.lock, self.db() as db:
            if (
                db.execute("SELECT COUNT(*) FROM tasks WHERE expires>?", (int(time.time()),)).fetchone()[0]
                >= 256
            ):
                raise WorkspaceError("edit_limit")
            task = uuid.uuid4().hex
            expires = int(time.time()) + hours * 3600
            db.execute(
                "INSERT INTO tasks(id,project,owner,revision,expires) VALUES(?,?,?,?,?)",
                (task, project, self.owner, revision, expires),
            )
        return dict(
            project=project,
            upload_id=task,
            expires_at=expires,
            url=f"{self.origin}/upload/{task}.{self.ticket(task)}/",
            next="Show url as a clickable upload link. After upload call get_upload_status and import_upload.",
        )

    def status(self, task, cursor=0, limit=32):
        with self.db() as db:
            db.execute("BEGIN")
            row = self.task(db, task)
            rows = db.execute(
                "SELECT idx,name,size,sha,offset,done FROM files WHERE task=? ORDER BY idx LIMIT ? OFFSET ?",
                (task, limit + 1, cursor),
            ).fetchall()
            pending = db.execute("SELECT count(*) FROM files WHERE task=? AND done=0", (task,)).fetchone()[0]
            state = (
                "imported"
                if row["receipt"]
                else "waiting"
                if not row["manifest"]
                else "receiving"
                if pending
                else "ready"
            )
            return dict(
                upload_id=task,
                project=row["project"],
                expected_revision=row["revision"],
                state=state,
                chunk_bytes=cap.CHUNK,
                file_limit=cap.UPLOAD_FILE,
                batch_limit=cap.BATCH,
                files=[dict(r) for r in rows[:limit]],
                next_cursor=cursor + limit if len(rows) > limit else None,
                receipt=json.loads(row["receipt"]) if row["receipt"] else None,
                detail=row["detail"],
            )

    def usage(self, db):
        pending = db.execute(
            "SELECT COALESCE(SUM(size),0) FROM files JOIN tasks ON tasks.id=files.task WHERE receipt IS NULL"
        ).fetchone()[0]
        return pending + sum(p.stat().st_size for p in self.objects.iterdir())

    def declare(self, task, items):
        if not isinstance(items, list) or not 1 <= len(items) <= 128:
            raise WorkspaceError("invalid_arguments")
        names = set()
        total = 0
        for entry in items:
            if not isinstance(entry, dict) or set(entry) != {"name", "size", "sha"}:
                raise WorkspaceError("invalid_arguments")
            name, size, sha = entry["name"], entry["size"], entry["sha"]
            raw_path(name)
            if (
                name.casefold() in names
                or type(size) is not int
                or not 0 <= size <= cap.UPLOAD_FILE
                or not isinstance(sha, str)
                or not re.fullmatch("[0-9a-f]{64}", sha)
                or size == 0
                and sha != hashlib.sha256(b"").hexdigest()
            ):
                raise WorkspaceError("invalid_arguments")
            names.add(name.casefold())
            total += size
        encoded = json.dumps(items, sort_keys=True)
        with self.lock, self.db() as db:
            row = self.task(db, task)
            if row["manifest"]:
                if row["manifest"] != encoded:
                    raise WorkspaceError("upload_conflict")
                return
            if total > cap.BATCH:
                raise WorkspaceError("edit_limit")
            self.expire_staging(db)
            # Cleanup and preallocation can take time. Recheck the requested task.
            self.task(db, task)
            if self.usage(db) + total > cap.ATTACHMENTS:
                raise WorkspaceError("edit_limit")
            cap.room(self.root, total + cap.CHUNK)
            directory = self.root / task
            if directory.exists():
                shutil.rmtree(directory)
            directory.mkdir(mode=0o700)
            try:
                for i, entry in enumerate(items):
                    with cap.reserve(self.root, entry["size"]), (directory / str(i)).open("xb") as out:
                        if entry["size"]:
                            os.posix_fallocate(out.fileno(), 0, entry["size"])
                        os.fsync(out.fileno())
                    db.execute(
                        "INSERT INTO files VALUES(?,?,?,?,?,0,?)",
                        (task, i, entry["name"], entry["size"], entry["sha"], int(entry["size"] == 0)),
                    )
                sync_dir(directory)
                sync_dir(self.root)
                db.execute("UPDATE tasks SET manifest=? WHERE id=?", (encoded, task))
            except BaseException:
                shutil.rmtree(directory)
                raise

    def check_chunk(self, db, task, idx, offset, length):
        row = self.task(db, task)
        item = db.execute("SELECT * FROM files WHERE task=? AND idx=?", (task, idx)).fetchone()
        if (
            row["receipt"]
            or not item
            or offset > item["offset"]
            or offset % cap.CHUNK
            or length != min(cap.CHUNK, item["size"] - offset)
            or length <= 0
        ):
            raise WorkspaceError("upload_conflict")
        return item

    def chunk(self, task, idx, offset, length, sha, stream):
        with self.lock, self.db() as db:
            item = self.check_chunk(db, task, idx, offset, length)
            if stream.tell() != length:
                raise WorkspaceError("upload_digest")
            stream.seek(0)
            if hashlib.file_digest(stream, "sha256").hexdigest() != sha:
                raise WorkspaceError("upload_digest")
            stream.seek(0)
            path = self.root / task / str(idx)
            # A completed raw upload can already be a read-only object after a retry.
            with path.open("rb" if offset < item["offset"] else "r+b") as dest:
                dest.seek(offset)
                if offset < item["offset"]:
                    check = hashlib.sha256()
                    remaining = length
                    while remaining:
                        data = dest.read(min(cap.MIB, remaining))
                        if not data:
                            raise WorkspaceError("task_drift")
                        check.update(data)
                        remaining -= len(data)
                    if check.hexdigest() != sha:
                        raise WorkspaceError("upload_conflict")
                    return
                shutil.copyfileobj(stream, dest, cap.MIB)
                dest.flush()
                os.fsync(dest.fileno())
            end = offset + length
            done = end == item["size"]
            if done and sha_file(path) != item["sha"]:
                db.execute("UPDATE files SET offset=0 WHERE task=? AND idx=?", (task, idx))
                db.commit()
                raise WorkspaceError("upload_digest")
            db.execute("UPDATE files SET offset=?,done=? WHERE task=? AND idx=?", (end, int(done), task, idx))

    def apply(self, task, mode, mapping):
        with self.lock, self.db() as db:
            row = self.task(db, task)
            intent = json.dumps([mode, mapping], sort_keys=True)
            if row["receipt"]:
                if row["applied_as"] != intent:
                    raise WorkspaceError("upload_conflict")
                return json.loads(row["receipt"])
            project, revision = row["project"], row["revision"]
            items = list(db.execute("SELECT * FROM files WHERE task=? ORDER BY idx", (task,)))
            if not items or any(not i["done"] for i in items):
                raise WorkspaceError("upload_incomplete")
            if mapping.keys() - {i["name"] for i in items}:
                raise WorkspaceError("invalid_arguments")
            # Resolve this exact intent before allocating space or unpacking a second time.
            marker = hashlib.sha256((task + intent).encode()).hexdigest()[:32]
            commit = None
            history = self.projects.root / project / "history"
            expected = 0 if revision is None else revision + 1
            # Only that revision can contain this commit. A normal first attempt
            # opens the store once below, with selection and revision checks.
            if (history / TreeStore._filename(expected)).is_file():
                with self.projects.store(project, selected=False) as store:
                    candidate = store.revisions[expected] if expected < len(store.revisions) else None
                    if candidate and candidate.get("upload_id") == marker:
                        commit = candidate
                        # A prior failure may have happened after rename but before directory sync.
                        sync_dir(history if revision is not None else self.projects.root)
                        managed, attached = self._replay_counts(row, mode, mapping, items, store, commit)
            if commit:
                result_revision = commit["revision"]
            else:
                result_revision, managed, attached = self._import_files(
                    db, row, items, mode, mapping, marker
                )
            result = dict(
                project=project,
                revision=result_revision,
                managed_files=managed,
                attachments=attached,
                next="Inspect list_files and list_attachments. Read /attachments/<path> in run_command or run_program. Publish validated outputs with publish_artifact.",
            )
            db.execute(
                "UPDATE tasks SET receipt=?,applied_as=?,detail=NULL WHERE id=?",
                (json.dumps(result), intent, task),
            )
        self.clean()
        return result

    def _checked_archive(self, task, item):
        archive = self.root / task / "0"
        checked_file(archive, item["size"], item["sha"], error="upload_digest")
        return archive

    def _replay_counts(self, row, mode, mapping, items, store, commit):
        if mode == "unpack":
            archive = self._checked_archive(row["id"], items[0])
            names = {m.filename: None for m in zip_members(archive) if not m.is_dir()}
        else:
            names = {mapping.get(i["name"], i["name"]): i for i in items}
        # The journal can outlive an interrupted receipt. Verify only this
        # upload's files and pins, against the original revision even after edits.
        blobs = []
        try:
            with store.view(commit) as view:
                for name, declared in names.items():
                    item = commit.get("attachments", {}).get(name)
                    if item is not None:
                        if mode == "text":
                            raise WorkspaceError("task_drift")
                        sha, size = item["sha256"], item["bytes"]
                        blobs.append((item, None))
                    else:
                        sha = commit["files"].get(name)
                        if mode == "raw" or not sha:
                            raise WorkspaceError("task_drift")
                        size = len(view.published_raw(canonical_parts(name, project=True)))
                    if declared and (sha, size) != (declared["sha"], declared["size"]):
                        raise WorkspaceError("task_drift")
            if blobs:
                self._check_pins(self.projects.root / row["project"] / "blobs", blobs)
        except (OSError, WorkspaceError):
            raise WorkspaceError("task_drift") from None
        return len(names) - len(blobs), len(blobs)

    def _check_pins(self, directory, blobs, *, created=None):
        """Publish and track new links in created, or verify both names read-only on replay."""
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise WorkspaceError("task_drift")
        verified = {}
        for item, source in blobs:
            sha, size = item["sha256"], item["bytes"]
            if sha in verified:
                if verified[sha] != size:
                    raise WorkspaceError("task_drift")
                continue
            verified[sha] = size
            dest, pin = self.objects / sha, directory / sha
            fresh = created is not None and not os.path.lexists(dest)
            path = source if fresh else dest
            info = checked_file(path, size, sha)
            if created is not None:
                # A pre-upgrade crash may have left a 0600 link in the pool.
                with path.open("rb") as stream:
                    if stat.S_IMODE(info.st_mode) != 0o444:
                        os.fchmod(stream.fileno(), 0o444)
                    os.fsync(stream.fileno())
                if fresh:
                    os.link(source, dest)
                if not os.path.lexists(pin):
                    os.link(dest, pin)
                    created.add(sha)
                    continue
            elif os.name == "posix" and stat.S_IMODE(info.st_mode) != 0o444:
                raise WorkspaceError("task_drift")
            if not os.path.samestat(info, pin.lstat()):
                raise WorkspaceError("task_drift")

    def _import_files(self, db, row, items, mode, mapping, marker):
        task, project, revision = row["id"], row["project"], row["revision"]
        pinned = self.projects.root / project / "blobs"
        with tempfile.TemporaryDirectory(prefix=".unpack-", dir=self.root) as temp:
            stage = Path(temp)
            texts, blobs = {}, {}
            if mode == "unpack":
                if len(items) != 1 or mapping:
                    raise WorkspaceError("invalid_arguments")
                archive = self._checked_archive(task, items[0])
                try:
                    size = sum(i.file_size for i in zip_members(archive))
                    if size > cap.BATCH or self.usage(db) + size > cap.ATTACHMENTS:
                        raise WorkspaceError("edit_limit")
                    cap.room(self.root, size + cap.TEXT)
                    with cap.reserve(self.root, size + cap.TEXT):
                        texts, blobs = unpack(archive, stage)
                except (ValueError, RuntimeError, zipfile.BadZipFile, WorkspaceError) as exc:
                    db.execute("UPDATE tasks SET detail=? WHERE id=?", (str(exc)[:512], task))
                    db.commit()
                    if isinstance(exc, WorkspaceError) and exc.code == "upload_sensitive":
                        raise
                    raise WorkspaceError("upload_archive") from exc
            else:
                for item in items:
                    path = mapping.get(item["name"], item["name"])
                    raw_path(path)
                    if path in blobs or path in texts:
                        raise WorkspaceError("edit_conflict")
                    source = self.root / task / str(item["idx"])
                    if mode == "text":
                        canonical_parts(path, project=True)
                        if (
                            item["size"] > cap.FILE
                            or sum(len(v) for v in texts.values()) + item["size"] > cap.TEXT
                        ):
                            raise WorkspaceError("edit_limit")
                        data = read_member(source, item["size"], item["sha"])
                        safe_text(data)
                        texts[path] = data
                    else:
                        blobs[path] = (
                            dict(sha256=item["sha"], bytes=item["size"], relative=False),
                            source,
                        )
            meta = {k: v[0] for k, v in blobs.items()}
            for name in list(texts):
                parts = name.split("/")
                for n in range(1, len(parts)):
                    texts.setdefault("/".join(parts[:n]), None)

            created = set()

            def link_objects(directory):
                if not blobs:
                    return
                directory.mkdir(mode=0o700, exist_ok=True)
                self._check_pins(directory, blobs.values(), created=created)
                sync_dir(directory)
                sync_dir(self.objects)
                sync_dir(directory.parent)

            if revision is None:
                validate_layout(texts, meta)
                result_revision = self.projects.create(
                    project, imported=(texts, meta, marker, link_objects)
                )["revision"]
            else:
                with self.projects.store(project) as store:
                    head, data = store.opened(revision)
                    attached = dict(head.get("attachments", {}))
                    for name, value in texts.items():
                        # A generated parent must not turn a file or attachment into a directory.
                        if (name in data and (value is None) != (data[name] is None)
                                or value is None and name in attached):
                            raise WorkspaceError("edit_conflict", hint="path_type")
                        attached.pop(name, None)
                    for name, (item, source) in blobs.items():
                        if name in data:
                            if data[name] is None:
                                raise WorkspaceError("edit_conflict", hint="path_type")
                            if mode == "raw":
                                raise WorkspaceError("raw_source_conflict")
                            del data[name]
                        if mode == "raw" and attached.get(name, {}).get("relative"):
                            asset_text(name, source, item["bytes"], item["sha256"])
                            meta[name] = dict(item, relative=True)
                    data.update(texts)
                    attached.update(meta)
                    validate_layout(data, attached)
                    try:
                        link_objects(pinned)
                        commit = store.commit(data, "edit_tree", attachments=attached, upload_id=marker)
                    except (OSError, WorkspaceError):
                        if created:
                            self.prune_pins(pinned, store, created)
                        raise
                    result_revision = commit["revision"]
            return result_revision, sum(v is not None for v in texts.values()), len(meta)
