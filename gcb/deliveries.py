"""Immutable release manifests and bytes in the controller's private state directory."""
from contextlib import closing
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import tempfile
import threading
import time
import zipfile

from . import capacity
from .command_results import verify_artifact
from .errors import WorkspaceError
from .task_storage import digest, encode_record, sync_dir

DAY = 86400
RELEASE = r"[0-9a-f]{32}"
TOKEN = re.compile(rf"({RELEASE})\.([0-2])\.([0-9]{{1,12}})\.([0-9a-f]{{64}})")
APPLICATION_ID = 0x47434235  # GCB5


class Deliveries:
    def __init__(self, policy, resource_url, projects, runs, clock=time.time):
        from .linuxfs import check_task_parent

        self.policy = policy
        self.root = policy.root
        self.origin = resource_url.removesuffix("/mcp")
        self.projects, self.runs = projects, runs
        self.clock = clock
        # ProjectRuns holds the controller's exclusive process lease. Serialize index changes,
        # filesystem cleanup and opening download descriptors inside that process.
        self.lock = threading.RLock()
        check_task_parent(self.root)
        index = self.root / "releases.sqlite3"
        if not index.exists() and any(self.root.iterdir()):
            raise ValueError("New delivery storage requires an empty dedicated directory")
        with closing(self.connect()) as db, db:
            identity = db.execute("PRAGMA application_id").fetchone()[0]
            if identity != APPLICATION_ID and (identity or db.execute("SELECT 1 FROM sqlite_master").fetchone()
                                                or any(p != index for p in self.root.iterdir())):
                raise ValueError("Unexpected delivery storage identity")
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS releases (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL, project TEXT NOT NULL,
                    request_key TEXT, request_hash TEXT NOT NULL, manifest TEXT NOT NULL,
                    bytes INTEGER NOT NULL, retain_until INTEGER, revoked INTEGER NOT NULL DEFAULT 0,
                    removed TEXT, UNIQUE(owner, project, request_key)
                );
                CREATE INDEX IF NOT EXISTS project_releases ON releases(owner, project);
                CREATE TABLE IF NOT EXISTS signing (id INTEGER PRIMARY KEY CHECK(id=1), secret BLOB NOT NULL);
            """)
            # A private URL must never become a bearer link after a configuration change.
            db.execute("CREATE TABLE IF NOT EXISTS delivery_policy "
                       "(id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL)")
            saved = db.execute("SELECT mode FROM delivery_policy WHERE id=1").fetchone()
            if saved is None:
                if policy.access_mode == "shared" and db.execute("SELECT 1 FROM releases LIMIT 1").fetchone():
                    raise ValueError("Unmarked delivery history: use a fresh empty directory for shared links")
                db.execute("INSERT INTO delivery_policy VALUES (1, ?)", (policy.access_mode,))
            elif saved[0] != policy.access_mode:
                raise ValueError("Delivery access mode changed: use a separate empty directory")
            db.execute(f"PRAGMA application_id={APPLICATION_ID}")
            if policy.preview_domain and "preview" not in {r[1] for r in db.execute("PRAGMA table_info(releases)")}:
                db.execute("ALTER TABLE releases ADD COLUMN preview TEXT")
            db.execute("INSERT OR IGNORE INTO signing VALUES (1, ?)", (secrets.token_bytes(32),))
            self.secret = db.execute("SELECT secret FROM signing WHERE id=1").fetchone()[0]
        self.clean()

    def connect(self):
        db = sqlite3.connect(self.root / "releases.sqlite3")
        db.row_factory = sqlite3.Row
        return db

    def clean(self):
        with self.lock, closing(self.connect()) as db:
            with db:
                db.execute("UPDATE releases SET removed='expired' WHERE removed IS NULL AND retain_until<=?",
                           (int(self.clock()),))
            live = {row[0] for row in db.execute("SELECT id FROM releases WHERE removed IS NULL")}
            # A crash can leave a pre-commit staging/final directory or a post-delete directory.
            for path in self.root.iterdir():
                if path.name.startswith(".staging-") or (re.fullmatch(RELEASE, path.name) and path.name not in live):
                    shutil.rmtree(path)
            if self.policy.preview_domain:
                for row in db.execute("SELECT id FROM releases WHERE removed IS NULL AND preview IS NULL"):
                    orphan = self.root / row[0] / "site"
                    if orphan.exists():
                        shutil.rmtree(orphan)

    def _row(self, db, project, delivery_id):
        row = db.execute("SELECT * FROM releases WHERE owner=? AND project=? AND id=?",
                         (self.runs.owner, project, delivery_id)).fetchone()
        if row is None:
            raise WorkspaceError("delivery_missing")
        return row

    def _describe(self, row, issue=False):
        now = int(self.clock())
        until = row["retain_until"]
        removed = row["removed"] or ("expired" if until is not None and until <= now else None)
        result = json.loads(row["manifest"])
        result.update(retain_until=until, revoked=bool(row["revoked"]), storage_state=removed or "retained")
        if self.policy.preview_domain and row["preview"]:
            result["preview"] = json.loads(row["preview"])
            result["preview"]["origin"] = f'https://p-{row["id"]}.{self.policy.preview_domain}'
        if issue:
            if removed or row["revoked"]:
                raise WorkspaceError("delivery_inactive")
            expiry = now + self.policy.link_days * DAY
            if "preview" in result:
                from .previews import OPEN, token
                preview = result["preview"]
                preview.update(url=preview["origin"] + OPEN + token(self, row["id"], expiry, "entry"),
                               link_expires_at=expiry)
            for index, obj in enumerate(result["objects"]):
                payload = f'{row["id"]}.{index}.{expiry}'
                signature = hmac.digest(self.secret, payload.encode("ascii"), "sha256").hex()
                obj.update(url=f"{self.origin}/files/{payload}.{signature}", link_expires_at=expiry)
        return result

    def _freeze(self, stage, project, revision, kinds, run_id, member, test_run_id, remaining):
        # Keep complete imported project archives on disk rather than duplicating large assets in RAM.
        if hasattr(self.projects,"write_export"):
            source = stage / ".source.zip"
            with source.open("x+b") as out:
                shared = "source_zip" in kinds and self.policy.access_mode == "shared"
                export = self.projects.write_export(project, revision, out, shared_source=shared)
        else:
            source, export = self.projects.export(project, revision)
        manifest = dict(project=project, revision=revision, snapshot_sha256=export["snapshot_sha256"],
                        source_zip_sha256=export["zip_sha256"], objects=[])
        if test_run_id:
            test = self.runs.get_run(test_run_id, project)
            if (test["action"] not in ("test_project", "run_command") or test["state"] != "succeeded"
                    or test["revision"] != revision or test["snapshot_sha256"] != export["snapshot_sha256"]
                    or (test["action"] == "run_command" and test.get("source_changes") != 0)):
                raise WorkspaceError("task_drift")
            manifest["test_run_id"] = test_run_id

        def add(kind, filename, size, write):
            nonlocal remaining
            if size > remaining or shutil.disk_usage(self.root).free - size < self.policy.reserve_bytes:
                raise WorkspaceError("storage_low")
            remaining -= size
            path = stage / str(len(manifest["objects"]))
            with capacity.reserve(self.root,size), path.open("xb") as stream:
                write(stream)
                stream.flush()
                os.fchmod(stream.fileno(), 0o400)
                os.fsync(stream.fileno())
            with path.open("rb") as stream:
                sha = hashlib.file_digest(stream, "sha256").hexdigest()
            manifest["objects"].append(dict(kind=kind, filename=filename, bytes=path.stat().st_size, sha256=sha))
            return sha

        if "source_zip" in kinds:
            filename = f"{project}-r{revision}-source.zip"
            if isinstance(source, Path):
                size = source.stat().st_size
                if size != export["bytes"]:
                    raise WorkspaceError("task_drift")
                if size > remaining or shutil.disk_usage(self.root).free < self.policy.reserve_bytes:
                    raise WorkspaceError("storage_low")
                with source.open("rb") as stream:
                    os.fchmod(stream.fileno(), 0o400)
                    os.fsync(stream.fileno())
                source.replace(stage / "0")
                remaining -= size
                manifest["objects"].append(dict(kind="source_zip", filename=filename, bytes=size,
                                                sha256=export["zip_sha256"]))
            else:
                add("source_zip", filename, len(source), lambda out: out.write(source))
        elif isinstance(source, Path):
            source.unlink()
        if not run_id:
            return manifest
        results = self.runs.results
        with results.locked():  # same directory flock as IAP clean-artifact
            meta = results.manifest(project, run_id)
            if meta["owner"] != self.runs.owner:
                raise WorkspaceError("run_missing")
            if (meta["revision"] != revision or meta["snapshot_sha256"] != export["snapshot_sha256"]
                    or meta["receipt"]["action"] != "run_command" or meta["state"] != "succeeded"
                    or meta.get("source_changes") != 0 or not meta.get("artifact_sha256")):
                raise WorkspaceError("task_drift")
            path = results.location(project, run_id) / "artifact.zip"
            if not path.is_file():
                raise WorkspaceError("run_result_missing")
            try:
                if path.stat().st_size != meta["artifact_bytes"] or verify_artifact(path) != meta["artifact_sha256"]:
                    raise WorkspaceError("task_drift")
                manifest["build"] = {k: meta[k] for k in ("run_id", "supply_id", "artifact_sha256", "artifact_bytes")}
                if "build_zip" in kinds:
                    with path.open("rb") as stream:
                        copied = add("build_zip", f"{project}-r{revision}-build.zip", meta["artifact_bytes"],
                                     lambda out: shutil.copyfileobj(stream, out))
                    if copied != meta["artifact_sha256"]:
                        raise WorkspaceError("task_drift")
                if member:
                    with zipfile.ZipFile(path) as archive:
                        try:
                            entry = archive.getinfo(member)
                        except KeyError:
                            raise WorkspaceError("path_missing") from None
                        if entry.is_dir():
                            raise WorkspaceError("path_missing")
                        with archive.open(entry) as stream:
                            add("build_file", Path(member).name, entry.file_size, lambda out: shutil.copyfileobj(stream, out))
                        manifest["objects"][-1]["member"] = member
            except (ValueError, zipfile.BadZipFile) as exc:
                raise WorkspaceError("task_drift") from exc
        return manifest

    def _stage_preview(self, manifest, objects, site, entry, spa, remaining):
        from .previews import extract
        if not self.policy.preview_domain:
            raise WorkspaceError("preview_disabled")
        for index, obj in enumerate(manifest["objects"]):
            if obj["kind"] == "build_zip" and obj["sha256"] == manifest["build"]["artifact_sha256"]:
                return extract(objects / str(index), obj["sha256"], site, entry, spa, remaining, self.policy.reserve_bytes)
        raise WorkspaceError("preview_invalid")

    def enable_preview(self, project, delivery_id, entry, spa):
        with self.lock, closing(self.connect()) as db:
            if not self.policy.preview_domain:
                raise WorkspaceError("preview_disabled")
            self.clean()
            row = self._row(db, project, delivery_id)
            receipt = self._describe(row, issue=True)
            if row["preview"]:
                if (receipt["preview"]["entry"], receipt["preview"]["spa"]) != (entry, spa):
                    raise WorkspaceError("idempotency_conflict")
                return receipt
            used = db.execute("SELECT COALESCE(SUM(bytes),0) FROM releases WHERE removed IS NULL").fetchone()[0]
            root = self.root / delivery_id
            with tempfile.TemporaryDirectory(dir=self.root, prefix=".staging-") as tmp:
                stage = Path(tmp) / "site"
                preview = self._stage_preview(receipt, root, stage, entry, spa, self.policy.max_bytes - used)
                if shutil.disk_usage(self.root).free < self.policy.reserve_bytes:
                    raise WorkspaceError("storage_low")
                if row["retain_until"] is not None and row["retain_until"] <= int(self.clock()):
                    raise WorkspaceError("delivery_inactive")
                stage.rename(root / "site")
                try:
                    sync_dir(root)
                    with db:
                        db.execute("UPDATE releases SET preview=?, bytes=bytes+? WHERE id=?",
                                   (json.dumps(preview), preview["bytes"], delivery_id))
                except (OSError, sqlite3.Error):
                    # The update may already be durable. Reconcile against committed rows before cleanup.
                    if db.in_transaction:
                        db.rollback()
                    self.clean()
                    raise
            return self._describe(self._row(db, project, delivery_id), issue=True)

    def publish(self, project, revision, kinds, run_id=None, member=None, test_run_id=None, request_key=None,
                preview_entry=None, spa=False):
        if (not kinds or len(set(kinds)) != len(kinds) or set(kinds) - {"source_zip", "build_zip", "build_file"}
                or bool(run_id) != bool(set(kinds) - {"source_zip"}) or bool(member) != ("build_file" in kinds)):
            raise WorkspaceError("invalid_arguments")
        if (preview_entry is not None and "build_zip" not in kinds) or (spa and preview_entry is None):
            raise WorkspaceError("preview_invalid")
        identity = [revision, sorted(kinds), run_id, member, test_run_id]
        if preview_entry is not None:
            identity += [preview_entry, spa]
        fingerprint = digest(encode_record(identity))
        with self.lock, closing(self.connect()) as db:
            if request_key:
                prior = db.execute("SELECT * FROM releases WHERE owner=? AND project=? AND request_key=?",
                                   (self.runs.owner, project, request_key)).fetchone()
                if prior:
                    if prior["request_hash"] != fingerprint:
                        raise WorkspaceError("idempotency_conflict")
                    return self._describe(prior, issue=True)
            if preview_entry is not None:
                if not self.policy.preview_domain:
                    raise WorkspaceError("preview_disabled")
                from .previews import check_entry
                check_entry(preview_entry)
            self.clean()
            used, count = db.execute("SELECT COALESCE(SUM(bytes),0), COUNT(*) FROM releases WHERE removed IS NULL").fetchone()
            if count >= self.policy.max_releases:
                raise WorkspaceError("delivery_limit")
            with tempfile.TemporaryDirectory(dir=self.root, prefix=".staging-") as tmp:
                stage = Path(tmp) / "objects"
                stage.mkdir(mode=0o700)
                manifest = self._freeze(stage, project, revision, kinds, run_id, member, test_run_id,
                                        self.policy.max_bytes - used)
                size = sum(obj["bytes"] for obj in manifest["objects"])
                preview = None
                if preview_entry is not None:
                    preview = self._stage_preview(manifest, stage, stage / "site", preview_entry, spa,
                                                  self.policy.max_bytes - used - size)
                    size += preview["bytes"]
                if used + size > self.policy.max_bytes or shutil.disk_usage(self.root).free < self.policy.reserve_bytes:
                    raise WorkspaceError("storage_low")
                delivery_id = secrets.token_hex(16)
                now = int(self.clock())
                manifest.update(delivery_id=delivery_id, created_at=now)
                days = self.policy.retention_days
                sync_dir(stage)
                final = self.root / delivery_id
                stage.rename(final)
                try:
                    sync_dir(self.root)
                    with db:
                        db.execute("""INSERT INTO releases
                            (id,owner,project,request_key,request_hash,manifest,bytes,retain_until)
                            VALUES (?,?,?,?,?,?,?,?)""", (delivery_id, self.runs.owner, project, request_key,
                            fingerprint, json.dumps(manifest), size, now + days * DAY if days else None))
                        if preview is not None:
                            db.execute("UPDATE releases SET preview=? WHERE id=?", (json.dumps(preview), delivery_id))
                except (OSError, sqlite3.Error):
                    try:
                        # Check durable registration from a separate connection before deleting bytes.
                        if db.in_transaction:
                            db.rollback()
                        with closing(self.connect()) as check:
                            if check.execute("SELECT 1 FROM releases WHERE id=?", (delivery_id,)).fetchone() is None:
                                shutil.rmtree(final)
                                sync_dir(self.root)
                    except (OSError, sqlite3.Error):
                        logging.warning("Could not reconcile failed publication %s; delivery cleanup will retry", delivery_id)
                    raise
            return self._describe(self._row(db, project, delivery_id), issue=True)

    def listing(self, project, before=None):
        with self.lock, closing(self.connect()) as db:
            rows = db.execute("""SELECT rowid,* FROM releases WHERE owner=? AND project=? AND rowid<?
                                 ORDER BY rowid DESC LIMIT 21""", (self.runs.owner, project, before or 2**63-1)).fetchall()
            return {"deliveries": [self._describe(row) for row in rows[:20]],
                    "next_before": rows[19]["rowid"] if len(rows) > 20 else None}

    def get(self, project, delivery_id, issue=False):
        with self.lock, closing(self.connect()) as db:
            return self._describe(self._row(db, project, delivery_id), issue)

    def manage(self, project, delivery_id, action, days=None):
        with self.lock, closing(self.connect()) as db:
            row = self._row(db, project, delivery_id)
            status = self._describe(row)
            if (action == "extend") != (days is not None):
                raise WorkspaceError("invalid_arguments")
            with db:
                if action == "delete":
                    db.execute("UPDATE releases SET removed='deleted' WHERE id=?", (delivery_id,))
                elif action == "revoke":
                    db.execute("UPDATE releases SET revoked=1 WHERE id=?", (delivery_id,))
                elif action in ("extend", "keep"):
                    if status["storage_state"] != "retained":
                        raise WorkspaceError("delivery_inactive")
                    until = row["retain_until"]
                    if action == "keep":
                        until = None
                    elif until is not None:
                        until = max(until, int(self.clock()) + days * DAY)
                    db.execute("UPDATE releases SET retain_until=? WHERE id=?", (until, delivery_id))
                else:
                    raise WorkspaceError("invalid_arguments")
            if action == "delete":
                self.clean()
            return self._describe(self._row(db, project, delivery_id))

    def open_download(self, token):
        match = TOKEN.fullmatch(token)
        if not match:
            return None
        delivery_id, index, expiry, signature = match.groups()
        expected = hmac.digest(self.secret, token.rsplit(".", 1)[0].encode("ascii"), "sha256").hex()
        if not hmac.compare_digest(expected, signature):
            return None
        with self.lock, closing(self.connect()) as db:
            now = int(self.clock())
            row = db.execute("""SELECT manifest FROM releases WHERE id=? AND owner=? AND revoked=0
                                AND removed IS NULL AND (retain_until IS NULL OR retain_until>?)""",
                             (delivery_id, self.runs.owner, now)).fetchone()
            if row is None or int(expiry) <= now:
                return None
            obj = json.loads(row["manifest"])["objects"][int(index)]
            try:
                fd = os.open(self.root / delivery_id / index, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                return None
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size != obj["bytes"]:
                os.close(fd)
                return None
            return fd, obj
