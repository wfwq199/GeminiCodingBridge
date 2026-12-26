"""Local Linux regression coverage for upload transactions and filesystem quotas."""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


@unittest.skipUnless(sys.platform == "linux" and os.access("/var/lib", os.W_OK), "private ext4 fixture")
class UploadTests(unittest.TestCase):
    def setUp(self):
        from gcb import capacity
        from gcb.errors import WorkspaceError
        from gcb.projects import Projects
        from gcb.uploads import Uploads

        self.error = WorkspaceError
        self.cap = capacity
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib")))
        self.catalog = Projects(folder, lambda *args: None)
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=str(folder)))
        self.deliveries = SimpleNamespace(
            projects=self.catalog,
            origin="https://gcb.test",
            runs=SimpleNamespace(owner="owner"),
            secret=b"local fixture",
        )
        self.store = Uploads(self.deliveries)
        self.catalog.create("one")

    def batch(self, items, rev=0, *, project="one"):
        task = self.store.create(project, rev, 1)["upload_id"]
        manifest = [dict(name=k, size=len(v), sha=hashlib.sha256(v).hexdigest()) for k, v in items.items()]
        self.store.declare(task, manifest)
        for i, v in enumerate(items.values()):
            if v:
                part = io.BytesIO(v)
                part.seek(0, 2)
                self.store.chunk(task, i, 0, len(v), manifest[i]["sha"], part)
        return task

    def test_web_intake_never_exposes_mapped_paths_or_materializes_unneeded_status(self):
        import asyncio
        import httpx
        from gcb.upload_http import serve

        async def app(scope, receive, send):
            await serve(self.store, scope, receive, send)

        async def exercise():
            upload = self.store.create("one", 0, 1)
            url, task = upload["url"], upload["upload_id"]
            data = b"local test"
            sha = hashlib.sha256(data).hexdigest()
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
                with patch.object(self.store, "status", wraps=self.store.status) as status:
                    for path in ("", "upload.js", "sha256.js", "upload.css"):
                        self.assertEqual((await client.get(url + path)).status_code, 200)
                    manifest = [dict(name="data.txt", size=len(data), sha=sha)]
                    self.assertEqual((await client.post(url + "manifest", json=manifest)).status_code, 200)
                    chunk = await client.put(url + "chunk/0/0", content=data, headers={"X-Chunk-SHA256": sha})
                    self.assertEqual(chunk.status_code, 200)
                    result = self.store.apply(task, "raw", {"data.txt": "private/target.dat"})
                    status.assert_not_called()
                self.assertEqual(result["files"], [dict(path="private/target.dat",
                                                        worker_path="/attachments/private/target.dat", relative=False)])
                self.assertEqual(result, self.store.status(task)["receipt"])
                web = await client.get(url + "status")
                self.assertEqual(web.json()["state"], "imported")
                self.assertEqual(web.json()["files"][0]["offset"], len(data))
                for value in ("target.dat", "receipt", "expected_revision", "detail", sha):
                    self.assertNotIn(value, web.text)
                with self.store.db() as db:
                    db.execute("UPDATE tasks SET expires=0 WHERE id=?", (task,))
                for path in ("", "upload.js", "status"):
                    self.assertEqual((await client.get(url + path)).status_code, 404)
                self.assertEqual((await client.post(url + "manifest", json=manifest)).status_code, 404)

        asyncio.run(exercise())

    def test_receipt_is_bounded_and_archive_capacity_errors_keep_their_cause(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as archive:
            archive.writestr("nested/asset.png", b"asset")
            for i in range(7):
                archive.writestr(f"f{i}.py", b"pass")
        task = self.batch({"source.zip": z.getvalue()})
        for code in ("storage_low", "edit_limit"):
            with patch.object(self.cap, "require_free", side_effect=self.error(code)), self.assertRaises(self.error) as err:
                self.store.apply(task, "unpack", {})
            self.assertEqual(err.exception.code, code)
            self.assertEqual(self.store.status(task)["state"], "ready")
        result = self.store.apply(task, "unpack", {})
        self.assertEqual((result["managed_files"], result["attachments"], result["omitted"]), (7, 1, 2))
        self.assertEqual(len(result["files"]), 6)
        self.assertTrue(result["files"][0]["relative"])
        self.catalog.edit("one", 1, [dict(op="write", path="more.py", content="x=1")])
        self.assertIn("list_attachments", result["next"])
        self.assertIn("no longer be current", result["next"])
        with self.assertRaisesRegex(self.error, "Expected 1, current 2"):
            self.catalog.listing_files("one", ".", 0, 32, result["revision"])
        self.assertEqual(result, self.store.apply(task, "unpack", {}))
        with self.assertRaisesRegex(self.error, "Already imported"):
            self.store.apply(task, "raw", {})

    def test_oversized_normalized_zip_never_publishes_or_consumes_the_upload(self):
        data = b"print(1)"
        task = self.store.create("new", None, 1)["upload_id"]
        sha = hashlib.sha256(data).hexdigest()
        self.store.declare(task, [dict(name="app.py", size=len(data), sha=sha)])
        part = io.BytesIO(data)
        part.seek(0, 2)
        self.store.chunk(task, 0, 0, len(data), sha, part)
        with patch.object(self.cap, "SOURCE_ZIP", 22), self.assertRaises(self.error) as err:
            self.store.apply(task, "text", {})
        self.assertEqual(err.exception.code, "edit_limit")
        self.assertFalse((self.catalog.root / "new").exists())
        self.assertEqual(self.catalog.selected(), "one")
        self.assertEqual(self.store.status(task)["state"], "ready")
        self.assertEqual(self.store.apply(task, "text", {})["revision"], 0)
        self.assertEqual(self.catalog.select("new")["revision"], 0)

    def test_ready_text_and_zip_must_still_match_the_upload(self):
        def archive(data):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("demo.py", data)
            return buf.getvalue()

        for mode, name, data, changed in [
            ("text", "demo.py", b"x=1", b"x=2"),
            ("unpack", "demo.zip", archive(b"x=1"), archive(b"x=2")),
        ]:
            self.assertEqual(len(data), len(changed))
            task = self.batch({name: data})
            staged = self.store.root / task / "0"
            for replacement in (changed, data[:-1], data + b"x"):
                with self.subTest(mode=mode, size=len(replacement)):
                    staged.write_bytes(replacement)
                    with patch("gcb.uploads.checked_zip_stream", side_effect=AssertionError("parsed drifted ZIP")), \
                            self.assertRaises(self.error) as err:
                        self.store.apply(task, mode, {})
                    self.assertEqual(err.exception.code, "upload_digest")
                    self.assertEqual(self.catalog.revision("one"), 0)
                    self.assertEqual(self.store.status(task)["state"], "ready")
                    self.assertEqual(staged.read_bytes(), replacement)
        staged.write_bytes(data)
        with patch("zipfile.ZipFile", wraps=zipfile.ZipFile) as opened:
            self.assertEqual(self.store.apply(task, mode, {})["revision"], 1)
        indexes = [source for (source, *_), _ in opened.call_args_list
                   if source == staged or getattr(source, "name", None) == str(staged)]
        self.assertEqual(len(indexes), 1)

    def test_conflict_then_keep_raw_zip(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as f:
            f.writestr(".git/data", b"old")
        task = self.batch({"project.zip": z.getvalue()})
        with self.assertRaises(self.error):
            self.store.apply(task, "unpack", {})
        self.assertIn(".git/data", self.store.status(task)["detail"])
        self.assertEqual(self.store.apply(task, "raw", {})["revision"], 1)
        with self.assertRaises(self.error):
            self.store.apply(task, "text", {})
        before = self.batch({"v.txt": b"bytes"}, 1)
        self.catalog.edit("one", 1, [dict(op="write", path="v.txt", content="changed")])
        with self.assertRaises(self.error) as conflict:
            self.store.apply(before, "raw", {})
        self.assertEqual(conflict.exception.code, "edit_conflict")
        with self.catalog.store("one") as store:
            self.assertEqual(set(store.revisions[-1]["attachments"]), {"project.zip"})

        self.assertEqual(self.store.status(before)["state"], "ready")
        result = self.store.apply(before, "raw", {"v.txt": "inputs/v.txt"})
        self.assertEqual((result["base_revision"], result["revision"]), (2, 3))
        with self.catalog.store("one") as store:
            head, data = store.opened()
            self.assertEqual(data["v.txt"], b"changed")
            self.assertFalse(head["attachments"]["inputs/v.txt"]["relative"])

    def test_unrelated_edit_and_switch_do_not_block_or_redirect_a_bound_addition(self):
        task = self.batch({"input.bin": b"input"})
        self.catalog.edit("one", 0, [dict(op="write", path="new.py", content="pass")])
        self.catalog.create("other")
        receipt = self.store.apply(task, "raw", {})
        self.assertEqual((receipt["project"], receipt["base_revision"], receipt["revision"]), ("one", 1, 2))
        self.assertEqual(self.catalog.selected(), "other")
        self.assertEqual(self.catalog.revision("other"), 0)
        self.assertEqual(self.store.apply(task, "raw", {}), receipt)
        with self.catalog.store("one", selected=False) as store:
            head, data = store.opened()
            self.assertEqual(data, {"new.py": b"pass"})
            self.assertEqual(set(head["attachments"]), {"input.bin"})

    def test_missing_ack_after_rebase_recovers_original_intent_before_accepting_changes(self):
        task = self.batch({"file": b"input"})
        self.catalog.edit("one", 0, [dict(op="write", path="other.py", content="pass")])
        mapping = {"file": "original.dat"}
        self.lose_receipt(task, "raw", mapping)
        self.catalog.edit("one", 2, [dict(op="write", path="other.py", content="x=1")])
        self.store.clean()
        with patch.object(self.store, "_import_files", side_effect=AssertionError("duplicate submission")):
            with self.assertRaisesRegex(self.error, "Already imported") as conflict:
                self.store.apply(task, "text", {"file": "second.py"}, expected_revision=3)
            receipt = self.store.status(task)["receipt"]
            details = conflict.exception.details
            self.assertEqual(details["paths"], ["original.dat"])
            for field in ("project", "revision", "base_revision", "files", "omitted"):
                self.assertEqual(details[field], receipt[field])
            self.assertEqual((receipt["base_revision"], receipt["revision"]), (1, 2))
            self.assertEqual(receipt["files"][0]["path"], "original.dat")
            self.assertEqual(receipt, self.store.apply(task, "raw", mapping))
        self.assertEqual(self.catalog.revision("one"), 3)

    def test_retry_after_failed_commit_keeps_initial_constraint_and_uploaded_bytes(self):
        from gcb.project_tree import TreeStore

        task = self.batch({"new.txt": b"original"})
        self.catalog.edit("one", 0, [dict(op="write", path="changed.txt", content="intervening")])
        with patch.object(TreeStore, "commit", side_effect=self.error("task_storage")), self.assertRaises(self.error):
            self.store.apply(task, "raw", {})
        self.assertEqual(self.catalog.revision("one"), 1)
        self.assertEqual(self.store.status(task)["expected_revision"], 0)
        mapping = {"new.txt": "changed.txt"}
        with self.assertRaisesRegex(self.error, "Expected 0, current 1"):
            self.store.apply(task, "text", mapping)
        self.catalog.edit("one", 1, [dict(op="write", path="y.txt", content="later")])
        with self.assertRaisesRegex(self.error, "Expected 1, current 2"):
            self.store.apply(task, "text", mapping, expected_revision=1)
        self.assertEqual(self.store.status(task)["state"], "ready")
        result = self.store.apply(task, "text", mapping, expected_revision=2)
        self.assertEqual((result["base_revision"], result["revision"]), (2, 3))
        self.assertEqual(result["files"], [{"path": "changed.txt"}])
        with self.catalog.store("one") as store:
            self.assertEqual(store.opened()[1], {"changed.txt": b"original", "y.txt": b"later"})

    def test_stale_raw_cannot_replace_or_resurrect_an_attachment_or_change_a_parent(self):
        first = self.batch({"file": b"old"})
        adding = self.batch({"file": b"competing"})
        self.store.apply(first, "raw", {})
        with self.assertRaisesRegex(self.error, "Expected 0, current 1"):
            self.store.apply(adding, "raw", {})
        update = self.batch({"file": b"replacement"}, 1)
        self.catalog.rollback("one", 1, 0)
        with self.assertRaisesRegex(self.error, "Expected 1, current 2"):
            self.store.apply(update, "raw", {})
        self.catalog.edit("one", 2, [dict(op="write", path="folder.txt", content="pass")])
        for name in ("folder.txt/child", "FOLDER.txt"):
            with self.assertRaises(self.error):
                self.store.apply(adding, "raw", {"file": name})
        self.assertEqual(self.catalog.revision("one"), 3)
        self.assertEqual(self.store.status(update)["state"], "ready")
        self.assertEqual(self.store.apply(update, "raw", {"file": "fresh.dat"})["revision"], 4)

    def test_new_project_task_cannot_target_an_existing_project_through_recovery(self):
        task = self.store.create("future", None, 1)["upload_id"]
        self.store.declare(task, [dict(name="input", size=0, sha=hashlib.sha256(b"").hexdigest())])
        self.catalog.create("future")
        for revision, code in ((0, "invalid_arguments"), (None, "project_exists")):
            with self.assertRaises(self.error) as err:
                self.store.apply(task, "raw", {}, expected_revision=revision)
            self.assertEqual(err.exception.code, code)
            if revision is None:
                self.assertIn("bound to a new project", str(err.exception))
        self.assertEqual(self.catalog.revision("future"), 0)
        self.assertEqual(self.store.status(task)["state"], "ready")

    def test_legacy_missing_receipt_does_not_admit_a_second_intent(self):
        task = self.batch({"draft": b"data"})
        self.lose_receipt(task, "raw", {})
        with self.store.db() as db:
            db.execute("UPDATE tasks SET applied_as=NULL WHERE id=?", (task,))
        with self.assertRaisesRegex(self.error, "outcome uncertain"):
            self.store.apply(task, "raw", {"draft": "other"})
        self.assertEqual(self.store.apply(task, "raw", {})["revision"], 1)
        self.assertEqual(self.catalog.revision("one"), 1)

    def test_rejected_sensitive_zip_keeps_original_for_raw_import(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("config.py", b"password='fixture-only'")
        raw = archive.getvalue()
        task = self.batch({"input.zip": raw})
        with self.assertRaises(self.error) as err:
            self.store.apply(task, "unpack", {})
        self.assertEqual(err.exception.code, "upload_sensitive")
        self.assertEqual(self.store.status(task)["detail"], str(err.exception))
        self.assertNotIn("fixture-only", str(err.exception))
        self.assertEqual(self.catalog.revision("one"), 0)
        self.assertEqual(self.store.apply(task, "raw", {})["attachments"], 1)
        with self.catalog.store("one") as store:
            meta = store.revisions[1]["attachments"]["input.zip"]
            self.assertFalse(meta["relative"])
            self.assertEqual(meta["sha256"], hashlib.sha256(raw).hexdigest())

    def test_import_cannot_change_an_existing_directory_or_implicit_parent(self):
        self.catalog.edit("one", 0, [dict(op="write", path="file.py", content="pass"),
                                      dict(op="mkdir", path="empty.py")])
        self.store.apply(self.batch({"asset.py": b"raw"}, 1), "raw", {})
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("asset.py/inner.png", b"image")
        tasks = {
            "text": self.batch({"f.py": b"updated"}, 2),
            "raw": self.batch({"f.py": b"other"}, 2),
            "unpack": self.batch({"src.zip": archive.getvalue()}, 2),
        }
        for mode, target in (("text", "file.py/inner.py"), ("text", "asset.py/inner.py"),
                             ("text", "empty.py"), ("raw", "file.py/inner.py"),
                             ("raw", "empty.py"), ("unpack", None)):
            with self.subTest(mode=mode, target=target), self.assertRaises(self.error) as err:
                self.store.apply(tasks[mode], mode, {"f.py": target} if target else {})
            self.assertEqual(err.exception.code, "edit_conflict")
        with self.catalog.store("one") as store:
            head, data = store.current(2)
            self.assertEqual(data, {"file.py": b"pass", "empty.py": None})
            self.assertEqual(set(head["attachments"]), {"asset.py"})
        self.store.apply(tasks["text"], "text", {"f.py": "file.py"})
        with self.catalog.store("one") as store:
            self.assertEqual(store.current(3)[1]["file.py"], b"updated")

    def test_object_is_readable_and_synced_before_link_and_on_legacy_retry(self):
        raw = b"image"
        task = self.batch({"a.bin": raw})
        source = self.store.root / task / "0"
        sha = hashlib.sha256(raw).hexdigest()
        pool = self.store.objects / sha
        pin = self.catalog.root / "one" / "blobs" / sha
        original = os.fsync

        def fail_sync(fd):
            if os.path.samestat(source.stat(), os.fstat(fd)):
                self.assertEqual(source.stat().st_mode & 0o777, 0o444)
                raise OSError("object sync")
            original(fd)

        with patch("os.fsync", fail_sync), self.assertRaisesRegex(OSError, "object sync"):
            self.store.apply(task, "raw", {})
        self.assertFalse(pool.exists())
        part = io.BytesIO(raw)
        part.seek(0, 2)
        self.store.chunk(task, 0, 0, len(raw), sha, part)
        source.chmod(0o600)
        pool.hardlink_to(source)  # Prior version died between link and chmod.
        self.store.clean()
        with patch("os.fsync", fail_sync), self.assertRaisesRegex(OSError, "object sync"):
            self.store.apply(task, "raw", {})
        self.assertFalse(pin.exists())
        self.assertEqual(self.catalog.revision("one"), 0)
        self.assertEqual(self.store.apply(task, "raw", {})["revision"], 1)
        self.assertTrue(pin.samefile(pool))
        self.assertEqual(pool.stat().st_mode & 0o777, 0o444)

    def test_reuse_checks_pool_content_and_pin_identity_once_per_digest(self):
        from gcb import attachments

        raw = b"image"
        task = self.batch({"a.bin": raw, "b.bin": raw})
        sha = hashlib.sha256(raw).hexdigest()
        pool = self.store.objects / sha
        pins = self.catalog.root / "one" / "blobs"
        pins.mkdir()
        pin = pins / sha
        staged = self.store.root / task / "0"

        def refused():
            with self.assertRaises(self.error) as err:
                self.store.apply(task, "raw", {})
            self.assertEqual(err.exception.code, "task_drift")
            self.assertEqual(self.catalog.revision("one"), 0)
            self.assertEqual(self.store.status(task)["state"], "ready")
            self.assertEqual(staged.read_bytes(), raw)

        for bad in (b"other", raw + b"!"):
            pool.write_bytes(bad)
            refused()
            self.assertEqual(pool.read_bytes(), bad)
        pool.unlink()
        pool.symlink_to(staged)
        refused()
        pool.unlink()
        pool.write_bytes(raw)
        pin.write_bytes(raw)
        refused()
        self.assertFalse(pin.samefile(pool))
        pin.unlink()
        pin.symlink_to(pool)
        refused()
        pin.unlink()
        pin.hardlink_to(pool)
        with patch.object(attachments, "sha_file", wraps=attachments.sha_file) as digest:
            self.assertEqual(self.store.apply(task, "raw", {})["attachments"], 2)
            digest.assert_called_once_with(pool)
        self.assertTrue(pin.samefile(pool))

    def test_uncertain_journal_sync_keeps_pins_and_replays(self):
        raw = b"simulated attachment"
        task = self.batch({"sample.dat": raw})
        project = self.catalog.root / "one"
        history = project / "history"
        original = os.fsync
        failed = []

        def fault(fd):
            if (history / "r-0001.json").exists() and os.path.samestat(history.stat(), os.fstat(fd)):
                failed.append(fd)
                raise OSError("injected history sync failure")
            original(fd)

        with patch("os.fsync", fault), self.assertRaises(self.error) as err:
            self.store.apply(task, "raw", {})
        self.assertEqual(err.exception.code, "task_storage")
        self.assertEqual(len(failed), 2)
        pin = project / "blobs" / hashlib.sha256(raw).hexdigest()
        self.assertEqual(pin.read_bytes(), raw)
        self.store.clean()
        self.assertTrue(pin.samefile(self.store.objects / pin.name))
        receipt = self.store.apply(task, "raw", {})
        self.assertEqual((receipt["revision"], receipt["attachments"]), (1, 1))
        self.assertEqual(self.catalog.revision("one"), 1)

    def lose_receipt(self, task, mode, mapping):
        with self.store.db() as db:
            db.execute("""CREATE TRIGGER lose_ack BEFORE UPDATE OF receipt ON tasks
                          BEGIN SELECT RAISE(ABORT, 'lost receipt'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "lost receipt"):
            self.store.apply(task, mode, mapping)
        with self.store.db() as db:
            db.execute("DROP TRIGGER lose_ack")

    def test_failed_probe_cannot_resurrect_a_rolled_back_import(self):
        from gcb.workspace import Workspace

        task = self.batch({"a.bin": b"original"})
        self.lose_receipt(task, "raw", {})
        self.catalog.rollback("one", 1, 0)
        self.store.clean()
        read = Workspace.raw

        def fault(workspace, parts, **kwargs):
            if parts == ("r-0001.json",):
                raise OSError("journal unavailable")
            return read(workspace, parts, **kwargs)

        with patch.object(Workspace, "raw", fault), self.assertRaises(self.error):
            self.store.apply(task, "raw", {"a.bin": "other.bin"})
        self.assertIsNone(self.store.status(task)["receipt"])
        # On Python 3.14 a transient stat error makes is_file() return False.
        probe = Path.is_file
        with patch.object(Path, "is_file", lambda p: p.name != "r-0001.json" and probe(p)):
            result = self.store.apply(task, "raw", {})
        self.assertEqual(result["revision"], 1)
        self.assertEqual(self.store.status(task)["receipt"], result)
        with self.catalog.store("one") as store:
            self.assertEqual(len(store.revisions), 3)
            self.assertNotIn("attachments", store.revisions[-1])
            self.assertEqual(sum("upload_id" in r for r in store.revisions), 1)
        pin = self.catalog.root / "one" / "blobs" / hashlib.sha256(b"original").hexdigest()
        self.assertTrue(pin.samefile(self.store.objects / pin.name))

    def test_durable_new_import_returns_receipt_even_if_selection_fails(self):
        task = self.store.create("new", None, 1)["upload_id"]
        self.store.declare(task, [dict(name="input", size=0, sha=hashlib.sha256(b"").hexdigest())])
        with (patch.object(self.catalog, "_select", side_effect=OSError("selection failed")),
              self.assertLogs("gcb.projects", "WARNING")):
            result = self.store.apply(task, "raw", {})
        self.assertEqual((result["project"], result["revision"], self.catalog.selected()), ("new", 0, "one"))
        self.assertIn("selection", result["next"])
        self.assertEqual(self.store.apply(task, "raw", {}), result)

    def test_create_replay_preserves_another_selection_and_rejects_an_unreadable_history(self):
        task = self.store.create("new", None, 1)["upload_id"]
        self.store.declare(task, [dict(name="input", size=0, sha=hashlib.sha256(b"").hexdigest())])
        self.lose_receipt(task, "raw", {})
        self.catalog.create("other")
        with patch.object(self.catalog, "_open_store", side_effect=OSError("unreadable")), self.assertRaises(OSError):
            self.store.apply(task, "raw", {})
        self.assertIsNone(self.store.status(task)["receipt"])
        result = self.store.apply(task, "raw", {})
        self.assertEqual((result["project"], result["revision"], self.catalog.selected()), ("new", 0, "other"))
        self.assertIn("selection", result["next"])

    def test_legacy_siblings_can_follow_only_a_proven_other_import(self):
        a, b, c = [self.batch({name: b"same"}) for name in ("a", "b", "b")]
        with self.store.db() as db:
            db.execute("UPDATE tasks SET applied_as=NULL")
        self.store.apply(b, "raw", {})
        with self.store.db() as db:
            db.execute("UPDATE tasks SET owner='someone-else' WHERE id=?", (b,))
        with self.assertRaisesRegex(self.error, "outcome uncertain"):
            self.store.apply(a, "raw", {})
        with self.store.db() as db:
            db.execute("UPDATE tasks SET owner='owner' WHERE id=?", (b,))
        self.assertEqual(self.store.apply(a, "raw", {})["revision"], 2)
        with self.assertRaisesRegex(self.error, "Expected 0, current 2"):
            self.store.apply(c, "raw", {})
        self.assertEqual(self.store.apply(c, "raw", {"b": "c"})["revision"], 3)
        with self.catalog.store("one") as store:
            self.assertEqual(set(store.revisions[-1]["attachments"]), {"a", "b", "c"})

    def test_two_hard_exits_do_not_block_project_writes(self):
        from gcb import linuxfs

        history = self.catalog.root / "one" / "history"
        task = self.batch({"a.bin": b"input"})
        for _ in range(2):
            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(linuxfs, "_rename", lambda *_: os._exit(17)):
                        self.store.apply(task, "raw", {})
                finally:
                    os._exit(99)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 17)
            self.store.clean()
        self.assertEqual(self.store.apply(task, "raw", {})["revision"], 1)
        self.assertEqual(self.catalog.edit("one", 1, [dict(op="write", path="ok.py", content="pass")])["revision"], 2)
        self.assertFalse(list(history.glob("p-*")))
        self.assertEqual(len(list(history.glob("g-*"))), 3)

    def test_repeated_crashes_before_publication_and_during_teardown(self):
        from gcb import linuxfs as fs

        history = self.catalog.root / "one" / "history"
        edit = [dict(op="write", path="src/app.py", content="x=1")]

        def crash(obj, attr, hook):
            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(obj, attr, hook):
                        self.catalog.edit("one", 0, edit)
                finally:
                    os._exit(99)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 31)
            self.assertEqual(self.catalog.revision("one"), 0)

        unlink = os.unlink
        def stop_mid_cleanup(path, **kwargs):
            unlink(path, **kwargs)
            if path == "app.py":
                os._exit(31)

        for _ in range(3):
            crash(fs, "write_new_child", lambda *_: os._exit(31))
        for _ in range(3):
            crash(fs, "publish_record", lambda *_: os._exit(31))
            crash(os, "unlink", stop_mid_cleanup)
        self.assertEqual(self.catalog.edit("one", 0, edit)["revision"], 1)
        self.assertFalse(list(history.glob("p-*")))
        self.assertEqual(len(list(history.glob("g-*"))), 2)

    def test_reclaim_only_unpublished_pairs_even_when_the_slot_has_since_been_taken(self):
        from gcb.task_storage import encode_record

        history = self.catalog.root / "one" / "history"
        self.catalog.edit("one", 0, [dict(op="write", path="app.py", content="pass")])
        first = json.loads((history / "r-0001.json").read_bytes())
        pending = history / ("p-" + "1"*32)
        stale = history / ("g-" + "1"*32)
        shutil.copytree(history / first["generation"], stale)
        pending.write_bytes(encode_record(first | {"generation": stale.name}))
        # A second record references a published tree. A third is incomplete.
        referenced = history / ("p-" + "2"*32)
        referenced.write_bytes(encode_record(first))
        incomplete = history / ("p-" + "3"*32)
        incomplete.write_bytes(b"{")
        self.catalog.edit("one", 1, [dict(op="write", path="app.py", content="x=2")])
        self.assertFalse(stale.exists())
        self.assertFalse(pending.exists())
        self.assertEqual(referenced.read_bytes(), encode_record(first))
        self.assertEqual(incomplete.read_bytes(), b"{")
        with self.catalog.store("one") as store:
            self.assertEqual(store.read_revision(store.revisions[1]), {"app.py": b"pass"})
        unknown = history / ("g-" + "3"*32)
        unknown.mkdir()
        (unknown / "important").write_bytes(b"keep")
        with self.assertRaisesRegex(self.error, "operator recovery"):
            self.catalog.edit("one", 2, [dict(op="write", path="app.py", content="x=3")])
        self.assertEqual((unknown / "important").read_bytes(), b"keep")
        self.assertEqual(self.catalog.revision("one"), 2)

    def test_raw_follow_charges_only_the_final_tree(self):
        with patch.object(self.cap, "PROJECT_ATTACHMENTS", 6):
            self.store.apply(self.batch({"old": b"12345"}), "raw", {})
            task = self.batch({"fresh": b"123"}, 1)
            self.catalog.rollback("one", 1, 0)
            with self.assertRaises(self.error):
                self.store.apply(task, "raw", {"fresh": "OLD/file"})
            self.assertEqual(self.store.apply(task, "raw", {})["revision"], 3)
            over = self.batch({"next": b"4567"}, 3)
            self.catalog.edit("one", 3, [dict(op="write", path="ok.py", content="pass")])
            with self.assertRaises(self.error) as err:
                self.store.apply(over, "raw", {})
            self.assertEqual(err.exception.code, "edit_limit")
            self.assertEqual(len(list(self.store.objects.iterdir())), 2)

    def test_failed_import_leaves_no_quota_tax_after_mode_change_or_expiry(self):
        with patch.object(self.cap, "ATTACHMENTS", 4):
            task = self.batch({"f.py": b"x=1"})
            with patch.object(self.catalog, "record", side_effect=OSError("audit")), self.assertRaises(self.error):
                self.store.apply(task, "raw", {})
            self.assertFalse(list(self.store.objects.iterdir()))
            with patch("gcb.uploads.sync_dir", side_effect=OSError("sync")), self.assertRaises(OSError):
                self.store.apply(task, "raw", {})
            self.assertTrue(list(self.store.objects.iterdir()))
            self.store.apply(task, "text", {})
            another = self.batch({"g.dat": b"abc"}, rev=1)
            self.assertFalse(list(self.store.objects.iterdir()))
            with patch("gcb.uploads.sync_dir", side_effect=OSError("sync")), self.assertRaises(OSError):
                self.store.apply(another, "raw", {})
            with self.store.db() as db:
                db.execute("UPDATE tasks SET expires=0 WHERE id=?", (another,))
            self.batch({"h.dat": b"abcd"}, rev=1)
            self.assertFalse(list(self.store.objects.iterdir()))

    def test_final_source_limit_before_pinning_zip_assets(self):
        from dataclasses import replace
        from gcb import project_tree

        self.catalog.edit("one", 0, [dict(op="write", path="main.py", content="x=1")])
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("a.py", b"ab")
            z.writestr("b.bin", b"\xff\x00")
        task = self.batch({"bundle.zip": data.getvalue()}, rev=1)
        with (patch.object(project_tree, "LIMITS", replace(project_tree.LIMITS, max_bytes=4)),
              patch.object(self.cap, "TEXT", 4), patch.object(self.store, "_check_pins") as pins,
              self.assertRaises(self.error) as error):
            self.store.apply(task, "unpack", {})
        self.assertEqual(error.exception.code, "edit_limit")
        pins.assert_not_called()
        self.assertFalse(list(self.store.objects.iterdir()))
        self.assertEqual(self.catalog.revision("one"), 1)
        self.assertEqual(self.store.apply(task, "unpack", {})["revision"], 2)

    def test_pool_link_and_pending_bytes_count_once_after_interrupted_import(self):
        task = self.batch({"file": b"12345"})
        with patch("gcb.uploads.sync_dir", side_effect=OSError("lost sync")), self.assertRaises(OSError):
            self.store.apply(task, "raw", {})
        self.store.clean()
        self.assertTrue((self.store.root / task / "0").samefile(next(self.store.objects.iterdir())))
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 5)
        with patch.object(self.cap, "ATTACHMENTS", 8):
            self.batch({"other": b"abc"})
        self.batch({"different-inode": b"12345"})
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 13)

    def test_staging_cleanup_is_not_part_of_the_receipt(self):
        task = self.batch({"file": b"12345"})
        staged = self.store.root / task
        remove = shutil.rmtree

        def fail(path, *args, **kwargs):
            if Path(path) == staged:
                raise OSError("busy")
            return remove(path, *args, **kwargs)

        with patch("shutil.rmtree", fail), self.assertLogs("gcb.uploads", "WARNING"):
            result = self.store.apply(task, "raw", {})
        self.assertTrue(staged.exists())
        self.assertEqual(result, self.store.apply(task, "raw", {}))
        with self.assertRaisesRegex(self.error, "Already imported"):
            self.store.apply(task, "raw", {"file": "other"})
        self.store.clean()
        self.assertFalse(staged.exists())
        self.assertEqual(self.catalog.revision("one"), 1)

    def test_deferred_staging_is_charged_across_restart_without_holding_other_receipts(self):
        from gcb.uploads import Uploads

        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("a.py", b"pass")
        archive = data.getvalue()
        remove = shutil.rmtree
        leftovers = set()

        def busy(path, *a, **kw):
            if path in leftovers:
                raise PermissionError("busy")
            return remove(path, *a, **kw)

        with patch("shutil.rmtree", busy), self.assertLogs("gcb.uploads", "WARNING"):
            for rev, (mode, name, value) in enumerate((
                ("text", "f.py", b"abcde"), ("raw", "a.bin", b"12"), ("unpack", "zip", archive)
            )):
                task = self.batch({name: value}, rev=rev)
                leftovers.add(self.store.root / task)
                self.store.apply(task, mode, {})
            self.store = Uploads(SimpleNamespace(projects=self.catalog, runs=SimpleNamespace(owner="owner"),
                                                 origin="https://gcb.test", secret=b"local fixture"))
            with self.store.db() as db:
                self.assertEqual(self.store.usage(db), len(archive) + 7)
            with patch.object(self.cap, "ATTACHMENTS", len(archive) + 8), self.assertRaises(self.error):
                self.batch({"large": b"ab"}, rev=3)
            free = self.batch({"ok.py": b"x"}, rev=3)
            self.assertEqual(self.store.apply(free, "text", {})["revision"], 4)
        self.store.clean()
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 2)

    def test_archive_recovers_only_matching_commits_without_reselection(self):
        from deploy.p43c.transfer import archive_project

        tasks = [("one", 1, self.batch({"file": b"abc"})), ("fresh", 0, self.store.create("fresh", None, 1)["upload_id"])]
        self.store.declare(tasks[1][2], [dict(name="input", size=0, sha=hashlib.sha256(b"").hexdigest())])
        self.catalog.create("other")
        for project, revision, task in tasks:
            self.lose_receipt(task, "raw", {})
            self.catalog.select("other")
            archive_project(self.catalog, project, revision)
            self.store.clean()
            with patch.object(self.store, "_import_files", side_effect=AssertionError("second import")):
                receipt = self.store.apply(task, "raw", {})
                self.assertEqual((receipt["project"], receipt["revision"]), (project, revision))
                self.assertEqual(receipt, self.store.apply(task, "raw", {}))
            self.assertEqual(self.catalog.selected(), "other")
            self.assertTrue((self.catalog.root / project).is_file())
            with self.assertRaises(self.error):
                self.catalog.info(project)
            for expected in (None, revision):
                with self.assertRaisesRegex(self.error, "archived"):
                    self.store.create(project, expected, 1)

    def test_an_uncommitted_intent_never_imports_into_an_archive(self):
        from deploy.p43c.transfer import archive_project

        task = self.batch({"file": b"abc"})
        with patch("gcb.uploads.sync_dir", side_effect=OSError("sync")), self.assertRaises(OSError):
            self.store.apply(task, "raw", {})
        archive_project(self.catalog, "one", 0)
        with patch.object(self.store, "_import_files", side_effect=AssertionError("write to archive")):
            with self.assertRaisesRegex(self.error, "archived"):
                self.store.apply(task, "raw", {})
        self.assertIsNone(self.store.status(task)["receipt"])

    def test_unpublished_projects_are_reclaimed_by_layout_not_attachment_presence(self):
        from gcb.projects import Projects

        root = self.catalog.root
        strange = root / ".import-abcde123"
        strange.mkdir()
        (strange / "keep").touch()
        for item in ("empty", "text", "raw"):
            tmp = Path(tempfile.mkdtemp(dir=root, prefix=".import-"))
            if item != "empty":
                self.catalog.create(item)
                (root / item).rename(tmp / "project")
                if item == "raw":
                    blobs = tmp / "project" / "blobs"
                    blobs.mkdir()
                    pooled = self.store.objects / hashlib.sha256(b"x").hexdigest()
                    pooled.write_bytes(b"x")
                    (blobs / pooled.name).hardlink_to(pooled)
            with self.assertLogs("gcb.projects", "WARNING"):
                Projects(root, self.catalog.record).clean_scratch()
            self.assertTrue((strange / "keep").is_file())
            self.assertFalse(tmp.exists())

    def test_import_cleanup_preserves_the_whole_unrecognized_group(self):
        from gcb.project_tree import project_zip

        root = self.catalog.root
        for problem in ("extra", "git", "link", "blob", "partial", "wrong-generation"):
            with self.subTest(problem=problem):
                self.catalog.create(problem, project_zip({"src": None, "src/f.py": b"pass"}))
                stage = Path(tempfile.mkdtemp(dir=root, prefix=".import-")) / "project"
                (root / problem).rename(stage)
                record = stage / "history/r-0000.json"
                generation = record.parent / json.loads(record.read_bytes())["generation"]
                source = generation / "src/f.py"
                if problem == "extra":
                    (generation / "src/keep").touch()
                elif problem == "git":
                    (generation / ".git").mkdir()
                    (generation / ".git/config").touch()
                elif problem == "link":
                    source.unlink()
                    source.hardlink_to(root / "one/base.zip")
                elif problem == "blob":
                    (stage / "blobs").mkdir()
                    (stage / "blobs" / ("c"*64)).touch()
                elif problem == "partial":
                    record.write_bytes(b"{")
                else:
                    generation = generation.rename(record.parent / ("g-" + "f"*32))
                    source = generation / "src/f.py"
                with self.assertLogs("gcb.projects", "WARNING"):
                    self.catalog.clean_scratch()
                self.assertTrue(source.is_file())
                self.assertTrue(record.is_file())
                self.assertTrue((stage / "base.zip").is_file())

    def test_partial_generation_cleanup_keeps_its_record_until_the_last_file_is_gone(self):
        from gcb.project_tree import project_zip

        root = self.catalog.root
        self.catalog.create("partial", project_zip({"src": None, "src/a.py": b"a", "src/b.py": b"b"}))
        stage = Path(tempfile.mkdtemp(dir=root, prefix=".import-")) / "project"
        (root / "partial").rename(stage)
        record = stage / "history/r-0000.json"
        generation = record.parent / json.loads(record.read_bytes())["generation"]
        record = record.rename(record.parent / ("p-" + generation.name[2:]))
        (generation / "src/a.py").unlink()
        unlink = os.unlink

        def busy(leaf, *args, **kwargs):
            if leaf == "b.py":
                raise PermissionError("busy")
            return unlink(leaf, *args, **kwargs)

        with patch("os.unlink", busy), self.assertLogs("gcb.projects", "WARNING"):
            self.catalog.clean_scratch()
        self.assertTrue(record.is_file())
        self.assertTrue((generation / "src/b.py").is_file())
        self.catalog.clean_scratch()
        self.assertFalse(stage.parent.exists())

    def test_unknown_staging_objects_are_preserved_charged_and_do_not_block_intake(self):
        root = self.store.root
        stray = root / ".unpack-abcdefgh"
        stray.write_bytes(b"stay")
        broken = root / ("a" * 32)
        broken.symlink_to(root / "missing", target_is_directory=True)
        extra = root / ("b" * 32)
        extra.mkdir()
        (extra / "0").write_bytes(b"123")
        (extra / "custom.data").write_bytes(b"keep")
        linked = root / ".unpack-12345678"
        linked.mkdir()
        (linked / "0").hardlink_to(stray)
        valid = root / ("c" * 32)
        valid.mkdir()
        (valid / "1").write_bytes(b"chunk")
        with self.assertLogs("gcb.uploads", "WARNING"):
            self.store.clean()
        self.assertFalse(valid.exists())
        self.assertTrue(broken.is_symlink())
        self.assertEqual((extra / "custom.data").read_bytes(), b"keep")
        self.assertTrue((extra / "0").exists())
        self.assertTrue((linked / "0").samefile(stray))
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 11 + broken.lstat().st_size)
        task = self.batch({"new": b"safe"})
        self.assertEqual(self.store.apply(task, "raw", {})["revision"], 1)

    def test_count_foreign_subtrees_once_without_crossing_mounts_or_deleting_them(self):
        import errno
        from gcb import linuxfs

        group = self.store.root / ".unpack-abcdefgh"
        folder = group / "0" / "deep"
        folder.mkdir(parents=True)
        item = folder / "unknown"
        item.write_bytes(b"opaque")
        (group / "1").hardlink_to(item)
        (folder / "link").symlink_to(group, target_is_directory=True)
        with self.assertLogs("gcb.uploads", "WARNING"):
            self.store.clean()
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 6 + (folder / "link").lstat().st_size)
        with (patch.object(linuxfs, "_open_at", side_effect=OSError(errno.EXDEV, "bind")),
              self.assertLogs("gcb.uploads", "WARNING")):
            self.store.clean()
            with self.store.db() as db:
                self.assertEqual(self.store.usage(db), group.lstat().st_size)
        self.assertEqual(item.read_bytes(), b"opaque")

    def test_declaration_never_replaces_an_unrecognized_preallocation(self):
        task = self.store.create("one", 0, 1)["upload_id"]
        stage = self.store.root / task
        stage.mkdir()
        (stage / "keep").write_bytes(b"unmanaged")
        files = [dict(name="empty", size=0, sha=hashlib.sha256(b"").hexdigest())]
        with self.assertRaises(self.error) as err:
            self.store.declare(task, files)
        self.assertEqual(err.exception.code, "task_storage")
        self.assertEqual((stage / "keep").read_bytes(), b"unmanaged")
        (stage / "keep").unlink()
        (stage / "0").touch()
        self.store.declare(task, files)
        self.assertEqual(self.store.status(task)["state"], "ready")

    def test_raw_receipt_requires_the_original_revision_pin(self):
        raw = b"first"
        task = self.batch({"input": raw})
        mapping = {"input": "sample.bin"}
        self.lose_receipt(task, "raw", mapping)
        self.store.apply(self.batch({"sample.bin": b"second"}, 1), "raw", {})
        pool = self.store.objects / hashlib.sha256(raw).hexdigest()
        pin = self.catalog.root / "one" / "blobs" / pool.name
        pin.unlink()
        for replacement in (None, raw):
            if replacement is not None:
                pin.write_bytes(replacement)
            with self.assertRaises(self.error) as err:
                self.store.apply(task, "raw", mapping)
            self.assertEqual(err.exception.code, "task_drift")
            self.assertEqual(self.store.status(task)["state"], "ready")
            self.assertEqual((self.store.root / task / "0").read_bytes(), raw)
        pin.unlink()
        pin.hardlink_to(pool)
        self.assertEqual(self.store.apply(task, "raw", mapping)["revision"], 1)
        self.assertEqual(self.catalog.revision("one"), 2)

    def test_text_receipt_checks_the_mapped_generation_after_later_edits(self):
        task = self.batch({"draft": b"x=1"})
        mapping = {"draft": "app.py"}
        self.lose_receipt(task, "text", mapping)
        self.catalog.edit("one", 1, [dict(op="write", path="app.py", content="x=2")])
        with self.catalog.store("one") as store:
            path = store.workspace.root / store.revisions[1]["generation"] / "app.py"
        path.write_bytes(b"x=9")
        with self.assertRaises(self.error) as err:
            self.store.apply(task, "text", mapping)
        self.assertEqual(err.exception.code, "task_drift")
        self.assertEqual((self.store.root / task / "0").read_bytes(), b"x=1")
        path.write_bytes(b"x=1")
        self.assertEqual(self.store.apply(task, "text", mapping)["revision"], 1)
        self.assertEqual(self.catalog.revision("one"), 2)

    def test_replay_unacknowledged_zip_uses_committed_revision_without_recharging(self):
        self.catalog.edit("one", 0, [dict(op="write", path="app.py", content="same"),
                                      dict(op="write", path="old.py", content="keep")])
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("app.py", b"same")
            z.writestr("dir/", b"")
            z.writestr("dir/empty.py", b"")
            z.writestr("icon.png", b"image")
        task = self.batch({"project.zip": archive.getvalue()}, 1)
        self.lose_receipt(task, "unpack", {})
        with self.store.db() as db:
            limit = self.store.usage(db)
        self.catalog.edit("one", 2, [dict(op="delete", path="dir")])
        self.store.clean()
        with (patch.object(self.cap, "ATTACHMENTS", limit),
              patch("gcb.uploads.unpack", side_effect=AssertionError("second extraction")),
              patch.object(self.store, "usage", side_effect=AssertionError("second admission"))):
            staged = self.store.root / task / "0"
            staged.write_bytes(archive.getvalue()[:-1])
            with self.assertRaises(self.error) as err:
                self.store.apply(task, "unpack", {})
            self.assertEqual(err.exception.code, "upload_digest")
            staged.write_bytes(archive.getvalue())
            pin = self.catalog.root / "one" / "blobs" / hashlib.sha256(b"image").hexdigest()
            pool = self.store.objects / pin.name
            pool.unlink()
            with self.assertRaises(self.error) as err:
                self.store.apply(task, "unpack", {})
            self.assertEqual(err.exception.code, "task_drift")
            self.assertEqual(staged.read_bytes(), archive.getvalue())
            pool.hardlink_to(pin)
            result = self.store.apply(task, "unpack", {})
            self.assertEqual(result, self.store.apply(task, "unpack", {}))
        self.assertEqual((result["revision"], result["managed_files"], result["attachments"]), (2, 2, 1))
        self.assertEqual(self.catalog.revision("one"), 3)
        with self.assertRaises(self.error) as conflict:
            self.store.apply(task, "raw", {})
        self.assertEqual(conflict.exception.code, "upload_conflict")

    def test_linux_single_task_rejects_long_names_and_discards_only_its_failed_writes(self):
        from contextlib import closing
        from gcb.edits import EditTask
        from gcb.workspace import fs

        root = self.catalog.root / "single"
        base = {"seed.py": b"x=0"}
        intents = Mock()
        exact = "界" * 84 + ".py"
        with closing(EditTask(root, base, intents)) as edit:
            intents.reset_mock()
            old = root / ("g-" + "f" * 32)
            old.mkdir()
            (old / "marker").write_bytes(b"keep")
            before = set(root.iterdir())
            for name in ("x" + exact, "界" * 85 + ".py", "xx" + exact):
                with self.assertRaises(self.error) as err:
                    edit.create_file(name, "pass", 0)
                self.assertEqual(err.exception.code, "path_denied")
            intents.assert_not_called()
            for _ in range(3):
                with (patch.object(fs, "publish_record", side_effect=OSError("before publish")),
                      self.assertRaises(self.error) as err):
                    edit.create_file("ok.py", "pass", 0)
                self.assertEqual(err.exception.code, "task_storage")
                self.assertEqual(set(root.iterdir()), before)
                self.assertEqual((old / "marker").read_bytes(), b"keep")
        with closing(EditTask(root, base, intents)) as edit:
            self.assertEqual(edit.create_file(exact, "pass", 0)["revision"], 1)
            self.assertEqual(edit.store.current(1)[1][exact], b"pass")

    def test_unpublished_attempts_clean_only_their_own_names(self):
        from gcb.workspace import fs

        history = self.catalog.root / "one" / "history"
        old = history / ("g-" + "f" * 32)
        old.mkdir()
        (old / "marker").write_bytes(b"keep")
        before = set(history.iterdir())
        original = fs.write_new_child
        edits = [dict(op="mkdir", path="src"), dict(op="write", path="src/new.py", content="ok")]

        for fail_at_journal in (False, True, False, True):
            def fault(*args):
                if not fail_at_journal:
                    original(*args)
                raise OSError("injected write failure")

            hook = "publish_record" if fail_at_journal else "write_new_child"
            with patch.object(fs, hook, fault), self.assertRaises(self.error) as err:
                self.catalog.edit("one", 0, edits)
            self.assertEqual(err.exception.code, "task_storage")
            self.assertEqual(set(history.iterdir()), before)
            self.assertEqual((old / "marker").read_bytes(), b"keep")
        self.assertEqual(self.catalog.edit("one", 0, edits)["revision"], 1)
        self.assertEqual(self.catalog.rollback("one", 1, 0)["revision"], 2)

    def test_auto_parents_never_replace_attachment_or_partially_commit_the_batch(self):
        self.store.apply(self.batch({"data": b"keep"}), "raw", {})
        with self.assertRaises(self.error):
            self.catalog.edit("one", 1, [dict(op="write", path="src/main.py", content="pass"),
                                         dict(op="write", path="data/nested/main.py", content="pass")])
        with self.catalog.store("one") as store:
            head, tree = store.opened(1)
            self.assertEqual(tree, {})
            self.assertEqual(set(head["attachments"]), {"data"})

    def test_delete_lists_only_bounded_relative_blockers_from_the_proposed_tree(self):
        from gcb.attachments import validate_layout

        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            for i in range(6):
                z.writestr(f"media/{i}.png", b"\x89PNG\0")
            z.writestr("other/ok.png", b"\x89PNG\0")
        self.store.apply(self.batch({"data.zip": archive.getvalue()}), "unpack", {})
        self.store.apply(self.batch({"raw": b"private"}, 1), "raw", {"raw": "media/private.dat"})
        deletion = dict(op="delete", path="media")
        with self.assertRaises(self.error) as err:
            self.catalog.edit("one", 2, [deletion])
        self.assertEqual(err.exception.code, "edit_conflict")
        paths = [f"media/{i}.png" for i in range(4)]
        self.assertEqual(err.exception.details, dict(blocked_assets=paths, omitted=2))
        for name in paths:
            self.assertIn(name, str(err.exception))
        for name in ("other/", "private.dat", "media/4.png"):
            self.assertNotIn(name, str(err.exception))
        with self.catalog.store("one") as store:
            head, _ = store.opened(2)
            with self.assertRaises(self.error) as invalid:
                validate_layout({}, head["attachments"])
            self.assertEqual(invalid.exception.details, {})
            self.assertNotIn("media/", str(invalid.exception))
        # Restoring the directory within the batch leaves the assets intact.
        result = self.catalog.edit("one", 2, [deletion, dict(op="write", path="media/info.txt", content="ok")])
        self.assertEqual(result["revision"], 3)

    def test_directory_move_carries_only_relative_assets_and_preserves_history(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("media/docs/intro.md", b"read")
            z.writestr("media/docs/logo.png", b"\x89PNG\0")
        self.store.apply(self.batch({"assets.zip": archive.getvalue()}), "unpack", {})
        self.store.apply(self.batch({"private.dat": b"private", "other.dat": b"other"}, 1), "raw",
                         {"private.dat": "media/input.dat", "other.dat": "busy/docs/logo.png"})
        for operation in (dict(op="delete", path="media"), dict(op="move", path="media", to="busy"),
                          dict(op="move", path="media", to="BUSY")):
            with self.subTest(op=operation), self.assertRaises(self.error) as err:
                self.catalog.edit("one", 2, [operation])
            self.assertEqual(err.exception.code, "edit_conflict")
            self.assertEqual(self.catalog.revision("one"), 2)
        changes = [dict(op="move", path="media", to="images"), dict(op="move", path="images/docs", to="icons")]
        result = self.catalog.edit("one", 2, changes)
        self.assertEqual(result["revision"], 3)
        with self.catalog.store("one") as store:
            original = store.revisions[2]["attachments"]
            moved = store.revisions[3]["attachments"]
            self.assertEqual(moved["icons/logo.png"], original["media/docs/logo.png"])
            self.assertTrue(moved["icons/logo.png"]["relative"])
            self.assertNotIn("media/docs/logo.png", moved)
            self.assertEqual(moved["media/input.dat"], original["media/input.dat"])
            self.assertFalse(moved["media/input.dat"]["relative"])
        self.catalog.rollback("one", 3, 2)
        for revision, prefix in ((2, "media/docs"), (3, "icons"), (4, "media/docs")):
            with zipfile.ZipFile(io.BytesIO(self.catalog.export("one", revision)[0])) as z:
                exported = {p: z.read(p) for p in z.namelist() if not p.endswith("/")}
                self.assertEqual(exported, {prefix + "/logo.png": b"\x89PNG\0", prefix + "/intro.md": b"read"})

    def test_raw_never_silently_becomes_source_but_can_update_an_asset(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("main.py", b"pass")
            z.writestr("art.png", b"\x89PNG")
        self.store.apply(self.batch({"app.zip": archive.getvalue()}), "unpack", {})
        task = self.batch({"main.py": b"password='fixture-only'"}, 1)
        with self.assertRaises(self.error) as err:
            self.store.apply(task, "raw", {})
        self.assertEqual(err.exception.code, "raw_source_conflict")
        with self.assertRaises(self.error) as err:
            self.store.apply(task, "raw", {"main.py": "art.png"})
        self.assertEqual(err.exception.code, "upload_sensitive")
        self.store.apply(task, "raw", {"main.py": "measurements.dat"})
        # Even when the pool has the right bytes, a different staging file
        # must not be used for the sensitive-text check on a relative asset.
        original = b"password='fixture-only'"
        retry = self.batch({"art.png": original}, 2)
        (self.store.root / retry / "0").write_bytes(b"x" * len(original))
        with self.assertRaises(self.error) as err:
            self.store.apply(retry, "raw", {})
        self.assertEqual(err.exception.code, "upload_digest")
        self.store.apply(self.batch({"art.png": b"updated image"}, 2), "raw", {})
        with self.catalog.store("one") as store:
            head, data = store.current(3)
            self.assertEqual(data, {"main.py": b"pass"})
            self.assertFalse(head["attachments"]["measurements.dat"]["relative"])
            self.assertTrue(head["attachments"]["art.png"]["relative"])
        with zipfile.ZipFile(io.BytesIO(self.catalog.export("one", 3)[0])) as z:
            self.assertEqual(set(z.namelist()), {"main.py", "art.png"})
            self.assertEqual(z.read("art.png"), b"updated image")

    def test_worker_cleanup_rejects_mounts_and_only_allows_hardlinks_in_the_view(self):
        import errno
        from gcb import linuxfs
        from gcb.attachments import clear_worker_view

        inputs = self.catalog.root / ".worker-input"
        nested = inputs / "art" / "nested"
        nested.mkdir(parents=True)
        pool = self.store.objects / "sample"
        pool.write_bytes(b"keep")
        leaf = nested / "asset"
        leaf.hardlink_to(pool)
        original = linuxfs._open_at
        for mount in (inputs.name, "nested"):
            def crossing(fd, name, flags, *, same_mount=True, **kwargs):
                if name == mount and same_mount:
                    raise OSError(errno.EXDEV, "simulated bind mount")
                return original(fd, name, flags, same_mount=same_mount, **kwargs)

            with patch.object(linuxfs, "_open_at", crossing), self.assertRaises(self.error) as err:
                clear_worker_view(inputs)
            self.assertEqual(err.exception.code, "task_drift")
            self.assertTrue(leaf.samefile(pool))

        parent = os.open(inputs.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError):
                linuxfs.discard_unpublished(parent, inputs.name, "absent")
        finally:
            os.close(parent)
        self.assertTrue(leaf.samefile(pool))
        clear_worker_view(inputs)
        self.assertEqual(list(inputs.iterdir()), [])
        self.assertEqual(pool.read_bytes(), b"keep")
        self.assertEqual(pool.stat().st_nlink, 1)

    def test_runs_without_delivery_start_with_empty_view_and_use_project_pins(self):
        from gcb.project_runs import ProjectRuns

        self.store.apply(self.batch({"sample.dat": b"data"}), "raw", {})
        self.catalog.edit("one", 1, [dict(op="write", path="main.py", content="pass")])
        state = self.catalog.root / ".test-runs"
        state.mkdir(mode=0o700)
        view = self.catalog.root / ".worker-input"
        view.mkdir()
        (view / "old").touch()
        startup = []
        job = Mock(development=True)
        job.startup_stop.side_effect = lambda: startup.append("stopped")

        def probe(path):
            self.assertEqual(startup, ["stopped"])
            self.assertEqual(path, view)
            self.assertEqual(list(view.iterdir()), [])
            startup.append("checked")

        def run(*args, relative, **kwargs):
            self.assertEqual(relative, [])
            self.assertEqual((view / "sample.dat").read_bytes(), b"data")
            return dict(state="succeeded")

        job.check_isolation.side_effect = probe
        job.run.side_effect = run
        settings = SimpleNamespace(issuer_url="https://example.test", allowed_subject="one",
                                   allowed_client_ids=["client"])
        with patch.object(self.cap, "ENABLED", True):
            runs = ProjectRuns(None, Mock(), settings, state=state, projects=self.catalog, job=job)
            try:
                receipt = runs.start("run_program", 2, "", "a" * 16, project="one", target="main.py")
                self.assertTrue(runs.finished.wait(5))
                self.assertEqual(runs.get_run(receipt["run_id"], "one")["state"], "succeeded")
                self.assertEqual(startup, ["stopped", "checked"])
                self.assertEqual(list(view.iterdir()), [])
            finally:
                runs.close()

    def test_locked_open_reuses_generation_but_commit_rechecks_drift(self):
        from gcb.project_tree import TreeStore

        self.catalog.edit("one", 0, [dict(op="write", path="a.py", content="pass")])
        check = TreeStore._read_generation
        with patch.object(TreeStore, "_read_generation", autospec=True, side_effect=check) as reads:
            result = self.catalog.listing_files("one", ".", 0, 10, 1)
            self.assertEqual(result["revision"], 1)
            self.assertEqual(reads.call_count, 1)
            self.catalog.snapshot("one", 1, "run_program", "a.py")
            self.assertEqual(reads.call_count, 2)
        with self.catalog.store("one") as store:
            head, tree = store.opened(1)
            tree["a.py"] = b"change"
            path = store.workspace.root / head["generation"] / "a.py"
            path.write_bytes(b"external")
            with self.assertRaises(self.error) as err:
                store.commit(tree, "edit_tree")
            self.assertEqual(err.exception.code, "task_drift")
            self.assertFalse((store.workspace.root / "r-0002.json").exists())
        with self.assertRaises(self.error) as err:
            self.catalog.select("one")
        self.assertEqual(err.exception.code, "task_drift")

    def test_reap_abandoned_pins_across_expiry_archive_and_mode_changes(self):
        from deploy.p43c.transfer import archive_project
        from gcb.uploads import Uploads

        root = self.catalog.root
        pool = self.store.objects
        raw = b"abc"
        sha = hashlib.sha256(raw).hexdigest()
        task = self.batch({"f.py": raw})
        pin = root / "one" / "blobs" / sha
        pid = os.fork()
        if pid == 0:
            try:
                with patch("gcb.uploads.sync_dir", side_effect=lambda *_: os._exit(43)):
                    self.store.apply(task, "raw", {})
            finally:
                os._exit(99)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 43)
        self.assertTrue(pin.samefile(pool / sha))
        self.assertEqual(self.catalog.revision("one"), 0)

        unlink = Path.unlink

        def blocked(path, **kwargs):
            if path.name == sha and path.parent.name == "blobs":
                raise OSError("one stale pin cannot be removed")
            return unlink(path, **kwargs)

        with patch.object(Path, "unlink", blocked), self.assertLogs("gcb.uploads", "WARNING"):
            self.store = Uploads(SimpleNamespace(projects=self.catalog, runs=SimpleNamespace(owner="owner"),
                                                 origin="https://gcb.test", secret=b"local fixture"))
            with self.store.db() as db:
                db.execute("UPDATE tasks SET expires=0 WHERE id=?", (task,))
            self.store.clean()
            with self.store.db() as db:
                self.assertEqual(self.store.usage(db), 3)
            self.catalog.create("other")
            self.catalog.edit("other", 0, [dict(op="write", path="ok.py", content="pass")])
            self.assertEqual(self.catalog.revision("other"), 1)
            archive_project(self.catalog, "one", 0)
            self.store.clean()
        archived = root / ".archived" / "one"
        original = (archived / "history" / "r-0000.json").read_bytes()
        self.assertTrue((archived / "blobs" / sha).samefile(pool / sha))
        self.store.clean()
        self.assertFalse((archived / "blobs" / sha).exists())
        self.assertFalse((pool / sha).exists())
        self.assertEqual((archived / "history" / "r-0000.json").read_bytes(), original)
        self.assertEqual(self.catalog.selected(), "other")

        # A failed raw attempt followed by a successful text import no longer has a pending row.
        current = self.store.create("other", 1, 1)["upload_id"]
        self.store.declare(current, [dict(name="f.py", size=3, sha=sha)])
        part = io.BytesIO(raw)
        part.seek(0, 2)
        self.store.chunk(current, 0, 0, 3, sha, part)
        with (patch("gcb.uploads.sync_dir", side_effect=OSError("publish interrupted")),
              patch.object(Path, "unlink", blocked), self.assertLogs("gcb.uploads", "WARNING"),
              self.assertRaisesRegex(OSError, "publish interrupted")):
            self.store.apply(current, "raw", {})
        self.assertEqual(self.store.apply(current, "text", {})["revision"], 2)
        self.store.clean()
        self.assertFalse((root / "other" / "blobs" / sha).exists())
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 0)

    def test_cleanup_does_not_guess_from_a_broken_history_or_an_unrelated_name(self):
        from deploy.p43c.transfer import archive_project

        self.store.apply(self.batch({"file": b"kept"}), "raw", {})
        self.catalog.rollback("one", 1, 0)
        archive_project(self.catalog, "one", 2)
        root = self.catalog.root / ".archived" / "one"
        pins = root / "blobs"
        pool = self.store.objects
        keep = pins / hashlib.sha256(b"kept").hexdigest()
        foreign = pins / "keep"
        foreign.write_bytes(b"unknown")
        detached = pins / ("f" * 64)
        detached.write_bytes(b"another")
        stale = pins / hashlib.sha256(b"stale").hexdigest()
        (pool / stale.name).write_bytes(b"stale")
        stale.hardlink_to(pool / stale.name)
        record = root / "history" / "r-0001.json"
        original = record.read_bytes()
        record.write_bytes(b"{")
        with self.assertLogs("gcb.uploads", "WARNING"):
            self.store.clean()
        self.assertTrue(keep.samefile(pool / keep.name))
        self.assertTrue(stale.samefile(pool / stale.name))
        record.write_bytes(original)
        with self.assertLogs("gcb.uploads", "WARNING"):
            self.store.clean()
        self.assertTrue(keep.samefile(pool / keep.name))
        self.assertFalse(stale.exists())
        self.assertEqual(foreign.read_bytes(), b"unknown")
        self.assertEqual(detached.read_bytes(), b"another")

    def test_corrupt_project_base_does_not_block_upload_startup_or_cleanup(self):
        import struct
        import zlib

        from deploy.p43c.transfer import archive_project
        from gcb.uploads import Uploads

        self.store.apply(self.batch({"app.py": b"x = 1\n"}, None, project="bad"), "text", {})
        self.store.apply(self.batch({"data.bin": b"kept"}, project="bad"), "raw", {})
        directory = self.catalog.root / "bad"
        original = (directory / "base.zip").read_bytes()
        # Single-member ZIP. Damage the DEFLATE block or mark the compression method unsupported.
        invalid_block = bytearray(original)
        invalid_block[30 + sum(struct.unpack_from("<HH", original, 26))] |= 7
        unknown_method = bytearray(original)
        for offset in (8, original.index(b"PK\x01\x02") + 10):
            struct.pack_into("<H", unknown_method, offset, 222)

        for archived in (False, True):
            if archived:
                archive_project(self.catalog, "bad", 1)
                directory = self.catalog.root / ".archived" / "bad"
            base = directory / "base.zip"
            pin = directory / "blobs" / hashlib.sha256(b"kept").hexdigest()
            for damaged, cause in ((invalid_block, zlib.error), (unknown_method, NotImplementedError)):
                with self.subTest(archived=archived, cause=cause):
                    revision = self.catalog.revision("one")
                    expired = self.batch({"old.txt": b"old"}, revision)
                    with self.store.db() as db:
                        db.execute("UPDATE tasks SET expires=0 WHERE id=?", (expired,))
                    base.write_bytes(damaged)
                    with self.assertLogs("gcb.uploads", "WARNING"):
                        self.store = Uploads(self.deliveries)
                    self.assertFalse((self.store.root / expired).exists())
                    peer = self.batch({f"new{revision}.txt": b"ok"}, revision)
                    self.assertEqual(self.store.apply(peer, "text", {})["revision"], revision + 1)
                    with self.assertRaises(self.error) as caught, self.catalog.upload_history("bad"):
                        pass
                    self.assertEqual(caught.exception.code, "task_drift")
                    self.assertIsInstance(caught.exception.__cause__, cause)
                    self.assertEqual(base.read_bytes(), damaged)
                    self.assertTrue(pin.samefile(self.store.objects / pin.name))
                base.write_bytes(original)
                self.store.clean()
                with self.catalog.upload_history("bad") as history:
                    self.assertEqual(len(history.revisions), 2)
                self.assertEqual(pin.read_bytes(), b"kept")

    def test_expiry_attempts_cleanup_just_once_and_later_reclaims_the_bytes(self):
        task = self.batch({"f.py": b"pass"})
        with self.store.db() as db:
            db.execute("UPDATE tasks SET expires=0 WHERE id=?", (task,))
        with (patch("shutil.rmtree", side_effect=PermissionError("busy")) as remove,
              self.assertLogs("gcb.uploads", "WARNING") as logs):
            self.store.clean()
        remove.assert_called_once_with(self.store.root / task)
        self.assertEqual(len(logs.records), 1)
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 4)
        self.store.clean()
        self.assertFalse((self.store.root / task).exists())

    def test_prune_walks_old_revisions_and_keeps_pins_if_history_changes(self):
        self.store.apply(self.batch({"sample.dat": b"first"}), "raw", {})
        self.store.apply(self.batch({"sample.dat": b"second"}, 1), "raw", {})
        project = self.catalog.root / "one"
        pins = project / "blobs"
        orphan = pins / hashlib.sha256(b"uncommitted").hexdigest()
        pool = self.store.objects / orphan.name
        pool.write_bytes(b"uncommitted")
        orphan.hardlink_to(pool)
        with self.catalog.store("one") as store:
            old = project / "history" / store._filename(1)
            previous = old.read_bytes()
            old.write_bytes(previous + b"\n")
            with self.assertRaises(self.error) as err:
                self.store.prune_pins(pins, store)
            self.assertEqual(err.exception.code, "task_drift")
            self.assertTrue(orphan.is_file())
            old.write_bytes(previous)
            self.store.prune_pins(pins, store)
            self.assertEqual({p.read_bytes() for p in pins.iterdir()}, {b"first", b"second"})
        self.assertEqual(self.catalog.changes("one", 2, 1, 0)["changes"],
                         [dict(path="sample.dat", change="modified")])
        self.catalog.rollback("one", 2, 1)
        self.assertEqual(self.catalog.history("one")["revisions"][-1],
                         dict(revision=3, operation="rollback_changes", target=1))

    def test_sync_recovery_recognizes_the_new_head_with_existing_history(self):
        from gcb.workspace import fs

        self.store.apply(self.batch({"sample.dat": b"first"}), "raw", {})
        publish = fs.publish_record

        def after_publish(*args):
            publish(*args)
            raise OSError("lost acknowledgement")

        with self.catalog.store("one") as store, patch.object(fs, "publish_record", after_publish):
            self.assertEqual(store.commit({"a.py": b"pass"}, "edit_tree")["revision"], 2)
            self.assertEqual(store.current(2)[1], {"a.py": b"pass"})
            self.assertEqual(store.revisions[1]["attachments"], store.revisions[2]["attachments"])
        self.assertEqual(self.catalog.revision("one"), 2)

    def test_dedup_and_retained_history(self):
        task = self.batch({"raw.csv": b"\xef\xbb\xbfnotes\r\n", "duplicate.bin": b"\xef\xbb\xbfnotes\r\n"})
        self.store.apply(task, "raw", {})
        self.assertEqual(len(list(self.store.objects.iterdir())), 1)
        self.store.apply(self.batch({"raw.csv": b"new"}, 1), "raw", {})
        self.catalog.rollback("one", 2, 1)
        self.store.clean()
        with self.catalog.store("one") as store:
            self.assertEqual(store.revisions[1]["attachments"], store.revisions[3]["attachments"])
            self.assertEqual(len(list(self.store.objects.iterdir())), 2)
            self.assertEqual(
                next(
                    (self.catalog.root / "one" / "blobs" / i["sha256"]).read_bytes()
                    for i in store.revisions[3]["attachments"].values()
                ),
                b"\xef\xbb\xbfnotes\r\n",
            )

    def test_source_preserves_exact_bytes(self):
        data = b"\xef\xbb\xbfscientific data\r\n"
        task = self.batch({"reading.csv": data})
        self.store.apply(task, "text", {})
        with self.catalog.store("one") as store:
            self.assertEqual(store.current()[1]["reading.csv"], data)

    def test_expiry_partial_then_purge(self):
        task = self.store.create("one", 0, 1)["upload_id"]
        self.store.declare(task, [dict(name="new.bin", size=1024, sha="0" * 64)])
        with self.assertRaises(self.error) as error:
            self.store.apply(task, "raw", {})
        self.assertEqual(error.exception.code, "upload_incomplete")
        with self.store.db() as db:
            db.execute("UPDATE tasks SET expires=1 WHERE id=?", (task,))
        with self.assertRaises(self.error):
            self.store.status(task)
        self.store.clean()
        self.assertFalse((self.store.root / task).exists())
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 0)

    def test_admission_reclaims_only_expired_staging(self):
        expired = self.store.create("one", 0, 1)["upload_id"]
        active = self.store.create("one", 0, 1)["upload_id"]
        incoming = self.store.create("one", 0, 1)["upload_id"]
        self.store.declare(expired, [dict(name="old.bin", size=120, sha="a" * 64)])
        self.store.declare(active, [dict(name="active.bin", size=40, sha="b" * 64)])
        with self.store.db() as db:
            db.execute("UPDATE tasks SET expires=1 WHERE id=?", (expired,))
        with patch.object(self.cap, "ATTACHMENTS", 200):
            self.store.declare(incoming, [dict(name="new.bin", size=80, sha="c" * 64)])
        self.assertFalse((self.store.root / expired).exists())
        self.assertEqual(self.store.status(active)["state"], "receiving")
        self.assertEqual((self.store.root / active / "0").stat().st_size, 40)
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 120)

    def test_unpack_checks_actual_length_and_crc_before_accepting(self):
        import zlib

        from gcb.attachments import unpack

        for name, data, expected_crc in (
            ("long", b"four", zlib.crc32(b"fou")),
            ("short", b"ab", zlib.crc32(b"ab")),
            ("crc", b"abc", zlib.crc32(b"xyz")),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                item = zipfile.ZipInfo("sample.txt")
                item.file_size = 3
                item.CRC = expected_crc
                stage = Path(folder)
                with patch("gcb.attachments.zipfile.ZipFile") as handler:
                    archive = handler.return_value.__enter__.return_value
                    archive.infolist.return_value = [item]
                    archive.open.return_value = io.BytesIO(data)
                    with self.assertRaises((ValueError, zipfile.BadZipFile)):
                        unpack(Path("fixture.zip"), stage)
                self.assertLessEqual((stage / "0").stat().st_size, item.file_size)

    def test_unpack_preserves_compressed_regular_and_empty_members(self):
        from gcb.attachments import unpack

        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as folder:
                stage = Path(folder)
                source = stage / "test.zip"
                with zipfile.ZipFile(source, "w", compression=method) as archive:
                    archive.writestr("nested/", b"")
                    archive.writestr("nested/empty.txt", b"")
                    archive.writestr("nested/table.csv", b"trial,value\r\n1,42\r\n")
                text, blobs = unpack(source, stage)
                self.assertFalse(blobs)
                self.assertEqual(text, {"nested": None, "nested/empty.txt": b"",
                                        "nested/table.csv": b"trial,value\r\n1,42\r\n"})

    def test_admission_combines_the_free_space_floor_with_live_reservations_once(self):
        for enabled, floor, required in ((False, 100, 100), (True, 100, 100), (True, 10, 55)):
            with (self.subTest(enabled=enabled, floor=floor), patch.multiple(self.cap, ENABLED=enabled, RESERVE=50),
                  patch("gcb.capacity.shutil.disk_usage", return_value=SimpleNamespace(free=required)) as free):
                with self.cap.reserve(self.store.root, 5, minimum_free=floor):
                    pass
                free.assert_called_once_with(self.store.root)
                free.return_value.free -= 1
                with self.assertRaisesRegex(self.error, "Free project disk"):
                    with self.cap.reserve(self.store.root, 5, minimum_free=floor):
                        self.fail("admitted below limit")

    def test_reserved_disk_and_attachment_budget(self):
        amount = 2048
        fake = SimpleNamespace(free=self.cap.RESERVE + amount)
        with (
            patch.object(self.cap, "ENABLED", True),
            patch("gcb.capacity.shutil.disk_usage", return_value=fake),
        ):
            with self.cap.reserve(self.store.root, amount):
                with self.assertRaises(self.error):
                    with self.cap.reserve(self.store.root, 1):
                        pass
            with self.cap.reserve(self.store.root, amount):
                pass
        task = self.store.create("one", 0, 1)["upload_id"]
        with patch.object(self.cap, "ATTACHMENTS", 100):
            with self.assertRaises(self.error):
                self.store.declare(task, [dict(name="sample", size=101, sha="a" * 64)])
        self.assertFalse((self.store.root / task).exists())
        task = self.batch({"one": b"123", "two": b"456"})
        with patch.object(self.cap, "PROJECT_ATTACHMENTS", 5), self.assertRaises(self.error):
            self.store.apply(task, "raw", {})
        self.assertEqual(self.catalog.revision("one"), 0)

    def test_preallocation_rejects_real_free_space_shortfall(self):
        import shutil

        task = self.store.create("one", 0, 1)["upload_id"]
        free = shutil.disk_usage(self.store.root).free
        with patch.object(self.cap, "RESERVE", free), self.assertRaises(self.error) as exc:
            self.store.declare(task, [dict(name="data", size=100 * 1024**2, sha="0" * 64)])
        self.assertEqual(exc.exception.code, "storage_low")
        self.assertFalse((self.store.root / task).exists())
        with self.store.db() as db:
            self.assertEqual(self.store.usage(db), 0)
