"""HTTPS intake. A durable offset is advanced only after the bytes have reached disk."""

import errno
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import sys
import threading
import time
import uuid
import zipfile
from contextlib import closing, contextmanager, nullcontext

from . import capacity as cap
from .attachments import (
    asset_text,
    check_namespace,
    checked_file,
    checked_zip_stream,
    pool_link,
    raw_path,
    read_member,
    sha_file,
    unpack,
)
from .errors import WorkspaceError
from .projects import PROJECT_ID, project_name, scratch
from .publication import SHA256
from .task_storage import canonical_parts, sync_dir
from .workspace import safe_text

MAX_BATCH_FILES = 128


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
        self.receiving = False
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
        self.clean()

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.root / "uploads.sqlite3")) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db

    def clean(self):
        # A task can expire or finish in a different mode. Only the locked project
        # history, including an archived project's history, owns its attachment pins.
        root = self.projects.root
        for entry in root.iterdir():
            if not re.fullmatch(PROJECT_ID, entry.name):
                continue
            try:
                if not ((entry / "blobs").is_dir() or (root / ".archived" / entry.name / "blobs").is_dir()):
                    continue
                with self.projects.upload_history(entry.name) as store:
                    if store is not None:
                        self.prune_pins(store.workspace.root.parent / "blobs", store)
            except (OSError, ValueError, zipfile.BadZipFile, WorkspaceError):
                logging.getLogger(__name__).warning("Pin cleanup deferred for %s", entry.name, exc_info=True)

        with self.lock, self.db() as db:
            self._expire(db)
            for path in self._leftovers(db):
                self._remove_staging(path)
            self._pool_usage()

    def _leftovers(self, db):
        active = {r[0] for r in db.execute(
            "SELECT id FROM tasks WHERE manifest IS NOT NULL AND receipt IS NULL"
        )}
        for path in self.root.iterdir():
            if (re.fullmatch("[0-9a-f]{32}", path.name) and path.name not in active
                    or re.fullmatch(r"\.unpack-[a-z0-9_]{8}", path.name)):
                yield path

    @staticmethod
    def _staging(path):
        """List direct children, or account for the entry itself without following links or mounts."""
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            return {path: info}
        if sys.platform != "linux":
            if path.is_mount() or path.is_junction():
                return {path: info}
            return {p: p.lstat() for p in path.iterdir()}

        from .linuxfs import open_child

        parent = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with open_child(parent, None, path.name, True) as (fd, _, _), os.scandir(fd) as entries:
                return {path / e.name: e.stat(follow_symlinks=False) for e in entries}
        except OSError as exc:
            if exc.errno == errno.EXDEV:
                return {path: info}
            raise
        finally:
            os.close(parent)

    def _remove_staging(self, path, items=None):
        try:
            files = self._staging(path)
            limit = cap.ENTRIES if path.name.startswith(".unpack-") else MAX_BATCH_FILES
            managed = all(stat.S_ISREG(f.st_mode) and re.fullmatch("0|[1-9][0-9]*", p.name)
                          and int(p.name) < limit for p, f in files.items())
            links = {(f.st_dev, f.st_ino) for f in files.values() if f.st_nlink > 1}
            if managed and links:
                # Only abandoned batches lack an index of object names.
                objects = (self.objects / item["sha"] for item in items) if items else self.objects.iterdir()
                for obj in objects:
                    if not SHA256.fullmatch(obj.name):
                        continue
                    try:
                        info = obj.lstat()
                    except FileNotFoundError:
                        continue
                    links.discard((info.st_dev, info.st_ino))
                    if not links:
                        break
            if not managed or links:
                logging.getLogger(__name__).warning("Preserving unrecognized upload staging: %s", path)
                return False
            shutil.rmtree(path)
            return True
        except OSError:
            logging.getLogger(__name__).warning("Upload staging cleanup deferred: %s", path, exc_info=True)
            return False

    def _pool_usage(self, staged=()):
        total = 0
        # The pool is private. Project pins (including archived ones) and
        # staged inputs keep their own hard links until they can be retired.
        for path in self.objects.iterdir():
            info = path.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and SHA256.fullmatch(path.name):
                try:
                    path.unlink()
                    continue
                except OSError:
                    logging.getLogger(__name__).warning("Upload object cleanup deferred: %s", path, exc_info=True)
            if (info.st_dev, info.st_ino) not in staged:
                total += info.st_size
        return total

    @staticmethod
    def _expire(db):
        # Commit first. A crash leaves a directory that _leftovers can reclaim.
        expired = db.execute("DELETE FROM tasks WHERE expires<=? RETURNING id", (int(time.time()),)).fetchall()
        db.commit()
        return expired

    def prune_pins(self, directory, store, created=None):
        if created is None:
            if not stat.S_ISDIR(directory.lstat().st_mode):
                raise WorkspaceError("task_drift")
            stale = {obj.name for obj in directory.iterdir()}
        else:
            stale = set(created)
        for revision in reversed(store.revisions):
            stale.difference_update(item["sha256"] for item in revision.get("attachments", {}).values())
            if not stale:
                return
        # Never prune from stale in-memory history after an uncertain commit.
        store._check_head()
        for name in stale:
            pin = directory / name
            try:
                if created is None and not pool_link(self.objects, name, pin.lstat()):
                    logging.getLogger(__name__).warning("Preserving unrecognized attachment link: %s", pin)
                    continue
                pin.unlink()
            except OSError:
                logging.getLogger(__name__).warning("Attachment cleanup deferred: %s", pin, exc_info=True)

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
        if revision is None:
            project_name(project)
            with self.projects.locked():
                self.projects.require_new_id(project)
        else:
            with self.projects.store(project, selected=False) as store:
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
                # Empty means never submitted. Legacy tasks have NULL until acknowledged.
                "INSERT INTO tasks(id,project,owner,revision,expires,applied_as) VALUES(?,?,?,?,?,'')",
                (task, project, self.owner, revision, expires),
            )
        return dict(
            project=project,
            upload_id=task,
            expires_at=expires,
            url=f"{self.origin}/upload/{task}.{self.ticket(task)}/",
            next="Show the clickable URL. After upload, call import_upload directly if mode and targets are known.",
        )

    def check_task(self, task):
        with self.db() as db:
            self.task(db, task)

    def status(self, task, cursor=0, *, web=False, ready_only=False):
        with self.db() as db:
            db.execute("BEGIN")
            row = self.task(db, task)
            if row["receipt"]:
                state = "imported"
            elif not row["manifest"]:
                state = "waiting"
            elif db.execute("SELECT 1 FROM files WHERE task=? AND done=0 LIMIT 1", (task,)).fetchone():
                state = "receiving"
            else:
                state = "ready"
            if ready_only and state in ("waiting", "receiving"):
                return None
            limit = MAX_BATCH_FILES if web else 32
            rows = db.execute(
                "SELECT idx,name,size,sha,offset,done FROM files WHERE task=? ORDER BY idx LIMIT ? OFFSET ?",
                (task, limit + 1, cursor),
            ).fetchall()
            result = dict(project=row["project"], state=state, chunk_bytes=cap.CHUNK,
                          file_limit=cap.UPLOAD_FILE, batch_limit=cap.BATCH)
            if web:
                # An upload link grants intake only, never mapped paths or the import receipt.
                return result | {"files": [{k: r[k] for k in ("idx", "name", "size", "offset", "done")} for r in rows]}
            return result | dict(
                upload_id=task, expected_revision=row["revision"], files=[dict(r) for r in rows[:limit]],
                next_cursor=cursor + limit if len(rows) > limit else None,
                receipt=json.loads(row["receipt"]) if row["receipt"] else None, detail=row["detail"],
            )

    def usage(self, db):
        # Reserve declared bytes even while a file is still being received.
        total = db.execute(
            "SELECT COALESCE(SUM(size),0) FROM files JOIN tasks ON tasks.id=files.task WHERE receipt IS NULL"
        ).fetchone()[0]
        # Only attempted imports (including legacy NULLs) can share pool inodes.
        staged = set()
        for task, idx in db.execute(
            "SELECT task,idx FROM files JOIN tasks ON tasks.id=files.task "
            "WHERE receipt IS NULL AND applied_as IS NOT '' AND done=1"
        ):
            try:
                info = (self.root / task / str(idx)).lstat()
            except FileNotFoundError:
                continue
            if info.st_nlink > 1:
                staged.add((info.st_dev, info.st_ino))
        # Count nested foreign data without authorizing its removal.
        pending = list(self._leftovers(db))
        while pending:
            path = pending.pop()
            for child, info in self._staging(path).items():
                if child != path and stat.S_ISDIR(info.st_mode):
                    pending.append(child)
                    continue
                identity = info.st_dev, info.st_ino
                if identity not in staged:
                    total += info.st_size
                    staged.add(identity)
        return total + self._pool_usage(staged)

    def declare(self, task, items):
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH_FILES:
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
            for (expired,) in self._expire(db):
                path = self.root / expired
                if os.path.lexists(path):
                    self._remove_staging(path)
            # A retry may own an interrupted preallocation. Release it before charging the batch.
            directory = self.root / task
            if os.path.lexists(directory) and not self._remove_staging(directory):
                raise WorkspaceError("task_storage")
            self.task(db, task)
            if self.usage(db) + total > cap.ATTACHMENTS:
                raise WorkspaceError("edit_limit")
            cap.require_free(self.root, cap.RESERVE + total + cap.CHUNK)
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
                self._remove_staging(directory)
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

    @staticmethod
    def _marker(task, intent):
        return hashlib.sha256((task + intent).encode()).hexdigest()[:32]

    def _confirmed_peer(self, db, row, revision, marker):
        # Legacy tasks have no saved intent. Only a confirmed sibling can
        # establish ownership of an otherwise unrecognized upload marker.
        peers = db.execute(
            "SELECT id, applied_as, receipt FROM tasks WHERE owner=? AND project=? "
            "AND id<>? AND receipt IS NOT NULL AND expires>?",
            (self.owner, row["project"], row["id"], int(time.time())),
        )
        return any(json.loads(receipt)["revision"] == revision and self._marker(other, saved) == marker
                   for other, saved, receipt in peers)

    def _recover_import(self, db, row, items, requested):
        pending = row["applied_as"]
        if pending == "":
            return None
        # The initial revision remains the user's constraint. A pending attempt
        # records exactly where to look, even after a safe additive rebase.
        base, intent = json.loads(pending) if pending else (row["revision"], requested)
        expected = 0 if base is None else base + 1
        project = row["project"]
        with self.projects.upload_history(project) as store:
            if store is None:
                if base is None:
                    return None
                raise WorkspaceError("project_missing")
            if expected > len(store.revisions):
                raise WorkspaceError("task_drift")
            history = store.workspace.root
            if expected < len(store.revisions):
                commit = store.revisions[expected]
                marker = commit.get("upload_id")
                if marker == self._marker(row["id"], intent):
                    sync_dir(history if base is not None else history.parent.parent)
                    mode, mapping = json.loads(intent)
                    return intent, self._replay_receipt(row, mode, mapping, items, store, commit)
                if pending is None and marker and not self._confirmed_peer(db, row, expected, marker):
                    raise WorkspaceError("upload_conflict", hint="unknown_import")
            if history.parent.parent != self.projects.root:
                raise WorkspaceError("project_missing", hint="archived")
            return None

    def apply(self, task, mode, mapping, expected_revision=None):
        with self.lock, self.db() as db:
            row = self.task(db, task)
            requested = json.dumps([mode, mapping], sort_keys=True)
            if row["receipt"]:
                result = json.loads(row["receipt"])
                if row["applied_as"] != requested:
                    raise WorkspaceError("upload_conflict", imported=result)
                return result
            items = list(db.execute("SELECT * FROM files WHERE task=? ORDER BY idx", (task,)))
            if not items or any(not i["done"] for i in items):
                raise WorkspaceError("upload_incomplete")
            recovered = self._recover_import(db, row, items, requested)
            if recovered:
                intent, result = recovered
            else:
                if mapping.keys() - {i["name"] for i in items}:
                    raise WorkspaceError("invalid_arguments")
                if row["revision"] is None and expected_revision is not None:
                    raise WorkspaceError("invalid_arguments", hint="new_project")
                intent = requested
                result = self._import_files(db, row, items, mode, mapping, intent, expected_revision)
            db.execute(
                "UPDATE tasks SET receipt=?,applied_as=?,detail=NULL WHERE id=?",
                (json.dumps(result), intent, task),
            )
            db.commit()
            # The receipt is durable. Startup and periodic cleanup retry leftovers.
            self._remove_staging(self.root / task, items)
        if intent != requested:
            raise WorkspaceError("upload_conflict", imported=result)
        return result

    def _checked_archive(self, task, item):
        archive = self.root / task / "0"
        checked_file(archive, item["size"], item["sha"], error="upload_digest")
        return archive

    @staticmethod
    def _receipt(project, revision, names, attachments):
        # Report this import only. Prefer inputs that need a worker path.
        paths = sorted(names, key=lambda name: (name not in attachments, name))
        files = []
        attached = sum(name in attachments for name in paths)
        for name in paths[:6]:
            item = {"path": name}
            if name in attachments:
                item.update(worker_path="/attachments/" + name, relative=attachments[name]["relative"])
            files.append(item)
        omitted = len(paths) - len(files)
        guidance = "Paths refer to this import revision, which may no longer be current."
        if omitted:
            guidance += " For more paths see the original manifest, mapping or ZIP."
            if attached:
                guidance += " list_attachments accepts this revision."
        if not revision:
            guidance += " The project was created. Shared selection may differ."
        return dict(project=project, revision=revision, base_revision=revision - 1 if revision else None,
                    managed_files=len(paths) - attached,
                    attachments=attached, files=files, omitted=omitted,
                    next=guidance)

    def _replay_receipt(self, row, mode, mapping, items, store, commit):
        if mode == "unpack":
            archive = self._checked_archive(row["id"], items[0])
            with checked_zip_stream(archive) as stream, zipfile.ZipFile(stream) as z:
                names = {m.filename: None for m in z.infolist() if not m.is_dir()}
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
                self._check_pins(store.workspace.root.parent / "blobs", blobs)
        except (OSError, WorkspaceError):
            raise WorkspaceError("task_drift") from None
        return self._receipt(row["project"], commit["revision"], names, commit.get("attachments", {}))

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

    @staticmethod
    def _check_additions(store, revision, head, mode, meta):
        # Only new raw inputs may follow unrelated edits. Check both namespaces,
        # including implicit directories. Commit validation checks the final layout.
        current = head["revision"]
        if mode == "raw" and revision < current:
            original = store.revisions[revision]
            if all(meta.keys().isdisjoint(version["files"]) and
                   meta.keys().isdisjoint(version.get("attachments", {})) for version in (original, head)):
                check_namespace(original["files"], original.get("attachments", {}).keys() | meta.keys())
                return
        raise WorkspaceError("edit_conflict", revisions=(revision, current), hint="upload_revision")

    def _import_files(self, db, row, items, mode, mapping, intent, expected_revision):
        task, project, revision = row["id"], row["project"], row["revision"]
        marker = self._marker(task, intent)

        pinned = self.projects.root / project / "blobs"
        with scratch(self.root, ".unpack-") if mode == "unpack" else nullcontext() as stage:
            texts, blobs = {}, {}
            if mode == "unpack":
                if len(items) != 1 or mapping:
                    raise WorkspaceError("invalid_arguments")
                archive = self._checked_archive(task, items[0])

                def reserve(size):
                    if self.usage(db) + size > cap.ATTACHMENTS:
                        raise WorkspaceError("edit_limit")
                    budget = size + cap.TEXT
                    return cap.reserve(self.root, budget, minimum_free=cap.RESERVE + budget)

                try:
                    with checked_zip_stream(archive) as stream:
                        texts, blobs = unpack(stream, stage, reserve=reserve)
                except (ValueError, RuntimeError, zipfile.BadZipFile, WorkspaceError) as exc:
                    db.execute("UPDATE tasks SET detail=? WHERE id=?", (str(exc)[:512], task))
                    db.commit()
                    if isinstance(exc, WorkspaceError):
                        raise
                    raise WorkspaceError("upload_archive") from exc
            else:
                text_bytes = 0
                for item in items:
                    path = mapping.get(item["name"], item["name"])
                    if path in blobs or path in texts:
                        raise WorkspaceError("edit_conflict")
                    source = self.root / task / str(item["idx"])
                    if mode == "text":
                        canonical_parts(path, project=True)
                        text_bytes += item["size"]
                        if item["size"] > cap.FILE or text_bytes > cap.TEXT:
                            raise WorkspaceError("edit_limit")
                        data = read_member(source, item["size"], item["sha"])
                        safe_text(data)
                        texts[path] = data
                    else:
                        raw_path(path)
                        blobs[path] = (
                            dict(sha256=item["sha"], bytes=item["size"], relative=False),
                            source,
                        )
            meta = {k: v[0] for k, v in blobs.items()}
            if mode == "text":
                for name in list(texts):
                    parts = name.split("/")
                    for n in range(1, len(parts)):
                        texts.setdefault("/".join(parts[:n]), None)

            created = set()

            def link_objects(directory):
                db.execute("UPDATE tasks SET applied_as=? WHERE id=?", (json.dumps([base, intent]), task))
                db.commit()
                if not blobs:
                    return
                directory.mkdir(mode=0o700, exist_ok=True)
                self._check_pins(directory, blobs.values(), created=created)
                sync_dir(directory)
                sync_dir(self.objects)
                sync_dir(directory.parent)

            if revision is None:
                base = None
                result_revision = self.projects.create(
                    project, imported=(texts, meta, marker, link_objects)
                )["revision"]
            else:
                with self.projects.store(project, selected=False) as store:
                    head, data = store.opened(expected_revision)
                    attached = dict(head.get("attachments", {}))
                    if expected_revision is None and revision != head["revision"]:
                        self._check_additions(store, revision, head, mode, meta)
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
                    base = head["revision"]
                    try:
                        commit = store.commit(data, "edit_tree", attachments=attached, upload_id=marker,
                                              link_objects=link_objects)
                    except (OSError, WorkspaceError):
                        if created:
                            self.prune_pins(pinned, store, created)
                        raise
                    result_revision = commit["revision"]
            names = [name for name, data in texts.items() if data is not None]
            return self._receipt(project, result_revision, names + list(meta), meta)
