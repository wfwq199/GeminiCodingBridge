"""Local Linux regression coverage for upload transactions and filesystem quotas."""

import hashlib
import io
import os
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
        self.store = Uploads(
            SimpleNamespace(
                projects=self.catalog,
                origin="https://gcb.test",
                runs=SimpleNamespace(owner="owner"),
                secret=b"local fixture",
            )
        )
        self.catalog.create("one")

    def batch(self, items, rev=0):
        task = self.store.create("one", rev, 1)["upload_id"]
        manifest = [dict(name=k, size=len(v), sha=hashlib.sha256(v).hexdigest()) for k, v in items.items()]
        self.store.declare(task, manifest)
        for i, v in enumerate(items.values()):
            if v:
                part = io.BytesIO(v)
                part.seek(0, 2)
                self.store.chunk(task, i, 0, len(v), manifest[i]["sha"], part)
        return task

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
                    with patch("gcb.uploads.zip_members", side_effect=AssertionError("parsed drifted ZIP")), \
                            self.assertRaises(self.error) as err:
                        self.store.apply(task, mode, {})
                    self.assertEqual(err.exception.code, "upload_digest")
                    self.assertEqual(self.catalog.revision("one"), 0)
                    self.assertEqual(self.store.status(task)["state"], "ready")
                    self.assertEqual(staged.read_bytes(), replacement)
        staged.write_bytes(data)
        self.assertEqual(self.store.apply(task, mode, {})["revision"], 1)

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
        before = self.batch({"v.dat": b"bytes"}, 1)
        self.catalog.edit("one", 1, [dict(op="write", path="marker.txt", content="changed")])
        with self.assertRaises(self.error) as conflict:
            self.store.apply(before, "raw", {})
        self.assertEqual(conflict.exception.code, "edit_conflict")
        with self.catalog.store("one") as store:
            self.assertEqual(set(store.revisions[-1]["attachments"]), {"project.zip"})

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
        self.store.clean(recover=True)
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
        self.store.clean(recover=True)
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
        self.store.clean(recover=True)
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
            original = fs.write_new_child

            def fail_after_write(parent, name, leaf, data, *, publish_as=None):
                original(parent, name, leaf, data)
                if publish_as:
                    raise OSError("injected before journal rename")

            for _ in range(3):
                with patch.object(fs, "write_new_child", fail_after_write), self.assertRaises(self.error) as err:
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
            def fault(parent, name, leaf, data, *, publish_as=None):
                if bool(publish_as) == fail_at_journal:
                    original(parent, name, leaf, data)
                    raise OSError("injected write failure")
                original(parent, name, leaf, data, publish_as=publish_as)

            with patch.object(fs, "write_new_child", fault), self.assertRaises(self.error) as err:
                self.catalog.edit("one", 0, edits)
            self.assertEqual(err.exception.code, "task_storage")
            self.assertEqual(set(history.iterdir()), before)
            self.assertEqual((old / "marker").read_bytes(), b"keep")
        self.assertEqual(self.catalog.edit("one", 0, edits)["revision"], 1)
        self.assertEqual(self.catalog.rollback("one", 1, 0)["revision"], 2)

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

    def test_prune_walks_old_revisions_and_keeps_pins_if_history_changes(self):
        self.store.apply(self.batch({"sample.dat": b"first"}), "raw", {})
        self.store.apply(self.batch({"sample.dat": b"second"}, 1), "raw", {})
        project = self.catalog.root / "one"
        pins = project / "blobs"
        orphan = pins / ("f" * 64)
        orphan.write_bytes(b"uncommitted")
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
        write = fs.write_new_child

        def after_publish(parent, name, leaf, data, *, publish_as=None):
            write(parent, name, leaf, data, publish_as=publish_as)
            if publish_as:
                raise OSError("lost acknowledgement")

        with self.catalog.store("one") as store, patch.object(fs, "write_new_child", after_publish):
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
