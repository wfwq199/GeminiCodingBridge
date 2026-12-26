"""Project path and edit semantics independent of storage or a running service."""
from contextlib import nullcontext
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

from gcb import job_probe
from gcb.attachments import clear_worker_view, raw_path, unpack, worker_view
from gcb.project_runs import ProjectRuns
from gcb.errors import WorkspaceError
from gcb.project_tree import TreeStore, apply_edits, check_layout, project_zip, read_zip
from gcb.projects import Projects, project_name
from gcb.uploads import Uploads
from gcb.workspace import safe_text


class ProjectPaths(unittest.TestCase):
    def test_source_zip_fits_stored_text_and_long_utf8_names(self):
        from gcb import capacity as cap
        from gcb.project_tree import ZIP_LIMIT

        # Four directories plus a leaf. Repeated names alone exceed the old
        # 4 MiB allowance on an expanded tree even before ZIP header costs.
        parent = ["界" * 55 + "d" * 46] * 4
        leaf = "界" * 55 + "x" * 41 + "0000.txt"
        path = "/".join(parent + [leaf])
        self.assertEqual((len(path), len(path.encode())), (512, 1062))
        check_layout({**{"/".join(parent[:i]): None for i in range(1, 5)}, path: b"x"})
        self.assertGreaterEqual(ZIP_LIMIT, cap.TEXT + cap.ENTRIES * (2 * len(path.encode()) + 76) + 22)
        self.assertEqual(ZIP_LIMIT, cap.SOURCE_ZIP)

    def test_project_ids_before_staging(self):
        catalog = Projects.__new__(Projects)
        catalog.locked = Mock()
        for name in ("aux", "con", "prn", "nul", "com1", "lpt9", "..", "X"):
            with self.subTest(name=name), self.assertRaises(WorkspaceError) as err:
                catalog.create(name)
            self.assertEqual(err.exception.code, "invalid_arguments")
        catalog.locked.assert_not_called()
        for name in ("project", "aux-test", "conductor", "a" * 40):
            self.assertEqual(project_name(name), name)

    def test_utf8_component_limits_on_edit_and_import(self):
        ok = "测" * 84 + ".py"
        tree = {ok: b"pass"}
        self.assertEqual(len(ok.encode()), 255)
        self.assertEqual(raw_path(ok), [ok])
        check_layout(tree)
        self.assertEqual(read_zip(project_zip(tree)), (tree, 0))
        for path in ("a" + ok, "测" * 85 + ".py", "测" * 86 + "/a.py", "bad\ud800.py"):
            with self.subTest(path=path):
                with self.assertRaises(WorkspaceError):
                    raw_path(path)
                with self.assertRaises(WorkspaceError) as err:
                    apply_edits({}, [dict(op="write", path=path, content="pass")])
                self.assertEqual(err.exception.code, "path_denied")
        with self.assertRaises(ValueError):
            read_zip(project_zip({"x" + ok: b"pass"}))

    def test_batched_edits_never_hide_an_invalid_intermediate_layout(self):
        def write(path):
            return dict(op="write", path=path, content="1")

        with patch("gcb.project_tree.check_layout", wraps=check_layout) as validate:
            tree = {}
            apply_edits(tree, [write(f"a{i}.py") for i in range(64)])
            self.assertEqual(len(tree), 64)
            validate.assert_called_once()
        for operations in (
            [write("bad/a.py"), dict(op="mkdir", path="bad")],
            [write("a.py"), write("A.py"), dict(op="delete", path="A.py")],
            [write("a.py"), write("a.py/b.py")],
            [write("node_modules/a.py"), write("module.py")],
        ):
            with self.subTest(operations=operations), self.assertRaises(WorkspaceError):
                apply_edits({}, operations)
        tree = {}
        apply_edits(tree, [dict(op="mkdir", path="src"), write("src/a.py"), write("src/b.py"),
                           dict(op="move", path="src", to="lib"),
                           dict(op="replace", path="lib/a.py", old="1", content="2")])
        self.assertEqual(tree, {"lib": None, "lib/a.py": b"2", "lib/b.py": b"1"})

    def test_write_creates_missing_parents_but_mkdir_is_strict(self):
        from dataclasses import replace
        from gcb.project_tree import LIMITS

        tree = {}
        write = dict(op="write", path="src/nested/main.py", content="pass")
        apply_edits(tree, [write, dict(write, path="src/nested/other.py")])
        self.assertEqual(tree, {"src": None, "src/nested": None, "src/nested/main.py": b"pass",
                                "src/nested/other.py": b"pass"})
        for op in (dict(op="mkdir", path="src"), dict(write, path="SRC/nested/main.py"),
                   dict(write, path="src/nested/main.py/sub.py"), dict(write, path="src/../bad.py")):
            with self.subTest(op=op), self.assertRaises(WorkspaceError):
                apply_edits(tree.copy(), [op])
        with patch("gcb.project_tree.LIMITS", replace(LIMITS, max_files=2)):
            with self.assertRaises(WorkspaceError) as err:
                apply_edits({}, [write])
            self.assertEqual(err.exception.code, "edit_limit")

    def test_base_text_checked_before_storage_and_changed_text_checked_again(self):
        denied = {"config.py": b"password='fixture-only'"}
        with patch.object(TreeStore, "_create_root") as create:
            with self.assertRaises(WorkspaceError) as err:
                TreeStore.from_archive(Path("unused"), project_zip(denied), Mock())
            self.assertEqual(err.exception.code, "text_denied")
            create.assert_not_called()
        tree = TreeStore.__new__(TreeStore)
        tree.base = {"config.py": b"pass"}
        tree.limits = SimpleNamespace(max_bytes=1024)
        with patch("gcb.project_tree.safe_text", wraps=safe_text) as scan:
            tree._validate_bytes(tree.base)
            tree._validate_bytes(tree.base.copy())
            scan.assert_called_once_with(b"pass")
            with self.assertRaises(WorkspaceError):
                tree._validate_bytes(denied)

    def test_replace_requires_one_match_including_overlaps(self):
        for text, old in (("aaa", "aa"), ("ababa", "aba"), ("重复复复", "复复"),
                          ("data data", "data"), ("abc", ""), ("abc", "x")):
            tree = {"a.txt": text.encode()}
            with self.subTest(old=old), self.assertRaises(WorkspaceError) as err:
                apply_edits(tree, [dict(op="replace", path="a.txt", old=old, content="ok")])
            self.assertEqual(err.exception.code, "edit_conflict")
            self.assertEqual(tree["a.txt"], text.encode())
        tree = {"a.txt": "a测试a".encode()}
        apply_edits(tree, [dict(op="replace", path="a.txt", old="测试", content="ok")])
        self.assertEqual(tree["a.txt"], b"aoka")


class ProjectHistory(unittest.TestCase):
    def setUp(self):
        from gcb.task_storage import digest, encode_record

        store = self.store = TreeStore.__new__(TreeStore)
        store.base_hashes = {"dir": None}
        store.base_id = digest(encode_record(store.base_hashes))
        store.limits = SimpleNamespace(max_revisions=256)
        store.workspace = Mock()
        self.raw = {}
        store.workspace.raw.side_effect = lambda path, limit: self.raw[path[0]]
        generations = set()
        previous = None
        for i in range(3):
            generation = f"g-{i:032x}"
            generations.add(generation)
            record = dict(schema=2, revision=i, base=store.base_id, previous=previous,
                          generation=generation, operation="edit_tree" if i else "task_init",
                          target=None, files=store.base_hashes | ({"a.py": f"{i:064x}"} if i else {}),
                          attachments={"sample.bin": dict(sha256="a" * 64, bytes=1, relative=False)})
            raw = self.raw[store._filename(i)] = encode_record(record)
            previous = digest(raw)
        store._layout = Mock(return_value=(set(self.raw), generations, set()))
        store._broken = False

    def test_history_and_head_need_no_old_trees_but_reading_one_checks_exact_bytes(self):
        store = self.store
        store.revisions = store._load_journal()
        self.assertTrue(all("files" not in r and "attachments" not in r for r in store.revisions.headers))
        projects = Projects.__new__(Projects)
        projects.store = Mock(return_value=nullcontext(store))
        store.workspace.raw.reset_mock()
        self.assertEqual(projects.history("demo")["revisions"], [
            dict(revision=i, operation="edit_tree" if i else "task_init", target=None) for i in range(3)
        ])
        store.workspace.raw.assert_not_called()
        self.assertEqual(store._check_head(), 0)
        self.assertEqual(store.workspace.raw.call_count, 1)
        self.assertEqual(store.revisions[1]["files"]["a.py"], f"{1:064x}")
        self.assertEqual(store.workspace.raw.call_count, 2)
        name = store._filename(1)
        self.raw[name] = self.raw[name].replace(b'"bytes":1', b'"bytes":2')
        with self.assertRaises(WorkspaceError) as err:
            projects.changes("demo", 2, 1, 0)
        self.assertEqual(err.exception.code, "task_drift")
        with self.assertRaises(WorkspaceError) as err:
            store._load_journal()
        self.assertEqual(err.exception.code, "task_drift")

    def test_only_identical_project_paths_and_kinds_reuse_layout_checks(self):
        with patch.object(self.store, "_validate_paths", wraps=self.store._validate_paths) as check:
            self.store._load_journal()
            self.assertEqual(check.call_count, 2)  # r1 adds a.py, r2 only changes its digest.
        name = self.store._filename(2)
        raw = self.raw[name]
        for before, after, code in [
            (b'"dir":null', b'"dir":"' + b"a" * 64 + b'"', "path_denied"),
            (b'"a.py"', b'"b.bin"', "path_denied"),
            (b'"a.py"', b'"x.py"', "task_drift"),  # No longer in canonical key order.
            (f"{2:064x}".encode(), b"z" * 64, "task_drift"),
        ]:
            with self.subTest(after=after):
                self.raw[name] = raw.replace(before, after)
                with self.assertRaises(WorkspaceError) as err:
                    self.store._load_journal()
                self.assertEqual(err.exception.code, code)

    def test_non_mapping_files_with_attachments_reports_drift(self):
        from gcb.task_storage import encode_record

        name = self.store._filename(2)
        record = json.loads(self.raw[name])
        self.assertTrue(record["attachments"])
        for files in ([], ["a.py"], None, "a.py"):
            with self.subTest(files=files):
                self.raw[name] = encode_record(record | {"files": files})
                with self.assertRaises(WorkspaceError) as err:
                    self.store._load_journal()
                self.assertEqual(err.exception.code, "task_drift")

    def test_repeated_paths_still_check_metadata_and_collisions_on_every_revision(self):
        name = self.store._filename(2)
        raw = self.raw[name]
        for before, after in [(b'"bytes":1', b'"bytes":true'), (b'"relative":false', b'"relative":0'),
                              (b'"a.py"', b'"SAMPLE.BIN"')]:
            with self.subTest(after=after):
                self.raw[name] = raw.replace(before, after)
                with self.assertRaises(WorkspaceError) as err:
                    self.store._load_journal()
                self.assertEqual(err.exception.code, "edit_conflict")


class UploadRecovery(unittest.TestCase):
    def test_unknown_head_does_not_prune(self):
        store = Mock(revisions=[{"revision": 0}])
        store._check_head.side_effect = WorkspaceError("task_storage")
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        uploads = Uploads.__new__(Uploads)
        uploads.objects = root / "objects"
        uploads.objects.mkdir()
        directory = root / "blobs"
        directory.mkdir()
        pin = directory / hashlib.sha256(b"keep").hexdigest()
        (uploads.objects / pin.name).write_bytes(b"keep")
        pin.hardlink_to(uploads.objects / pin.name)
        with self.assertRaises(WorkspaceError):
            uploads.prune_pins(directory, store)
        store._check_head.assert_called_once()
        self.assertTrue(pin.samefile(uploads.objects / pin.name))

    def test_exact_marker_replays_without_staging_or_admission(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "demo" / "history").mkdir(parents=True)
        (root / "demo" / "history" / "r-0001.json").touch()
        projects = SimpleNamespace(root=root, locked=nullcontext)
        uploads = Uploads(SimpleNamespace(projects=projects, runs=SimpleNamespace(owner="test"),
                                           origin="https://fixture.test", secret=b"fixture"))
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("nested/", b"")
            z.writestr("nested/icon.png", b"image")
            z.writestr("main.py", b"pass")
        task = "a" * 32
        intent = json.dumps(["unpack", {}])
        marker = hashlib.sha256((task + intent).encode()).hexdigest()[:32]
        sha = hashlib.sha256(b"image").hexdigest()
        pool = uploads.objects / sha
        pool.write_bytes(b"image")
        pins = root / "demo" / "blobs"
        pins.mkdir()
        (pins / sha).hardlink_to(pool)
        if sys.platform == "linux":
            pool.chmod(0o444)
        record = dict(revision=1, upload_id=marker,
                      files={"main.py": hashlib.sha256(b"pass").hexdigest(), "old.py": "c" * 64},
                      attachments={"nested/icon.png": dict(sha256=sha, bytes=5, relative=True), "unrelated": {}})
        view = Mock()
        view.published_raw.return_value = b"pass"
        store = Mock(revisions=[{}, record, {"files": {}}])
        store.workspace.root = root / "demo" / "history"
        store.view.return_value = nullcontext(view)
        projects.upload_history = Mock(return_value=nullcontext(store))
        (uploads.root / task).mkdir()
        raw = archive.getvalue()
        (uploads.root / task / "0").write_bytes(raw)
        with uploads.db() as db:
            db.execute("INSERT INTO tasks VALUES (?, 'demo', 'test', 0, 9999999999, '[]', NULL, NULL, NULL)",
                       (task,))
            db.execute("INSERT INTO files VALUES (?, 0, 'demo.zip', ?, ?, ?, 1)",
                       (task, len(raw), hashlib.sha256(raw).hexdigest(), len(raw)))
        with patch("gcb.uploads.sync_dir") as sync, patch.object(uploads, "_import_files") as stage:
            result = uploads.apply(task, "unpack", {})
            sync.assert_called_once_with(root / "demo" / "history")
            stage.assert_not_called()
            store.view.assert_called_once_with(record)
            view.published_raw.assert_called_once_with(("main.py",))
        self.assertEqual((result["revision"], result["managed_files"], result["attachments"]), (1, 1, 1))
        self.assertFalse((uploads.root / task).exists())
        self.assertEqual(result, uploads.apply(task, "unpack", {}))
        with self.assertRaises(WorkspaceError) as err:
            uploads.apply(task, "raw", {})
        self.assertEqual(err.exception.code, "upload_conflict")


class WorkerInputs(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inputs = self.root / ".worker-input"
        self.objects = self.root / "demo" / "blobs"
        self.objects.mkdir(parents=True)
        data = b"sprite"
        self.sha = hashlib.sha256(data).hexdigest()
        (self.objects / self.sha).write_bytes(data)
        self.assets = {"images/bg.png": dict(bytes=len(data), sha256=self.sha, relative=True)}

    def test_mount_identity_flags_empty_and_unexpected_bind(self):
        self.inputs.mkdir()
        info = self.inputs.stat()
        identity = (info.st_dev, info.st_ino)
        mount = {"/attachments": ("ext4", "ro")}
        with patch.object(job_probe, "Path", return_value=self.inputs):
            self.assertTrue(job_probe.attachment_mount_ok(mount, identity))
            self.assertFalse(job_probe.attachment_mount_ok(mount, (0, 0)))
            self.assertFalse(job_probe.attachment_mount_ok({"/attachments": ("ext4", "rw")}, identity))
            self.assertFalse(job_probe.attachment_mount_ok(mount, None))
            self.assertTrue(job_probe.attachment_mount_ok({}, None))
            (self.inputs / "stale").touch()
            self.assertFalse(job_probe.attachment_mount_ok(mount, identity))

    def test_empty_revision_and_bad_digest_cannot_use_old_inputs(self):
        worker_view(self.inputs, self.objects, self.assets)
        self.assertTrue((self.inputs / "images/bg.png").samefile(self.objects / self.sha))
        worker_view(self.inputs, self.objects, {})
        self.assertEqual(list(self.inputs.iterdir()), [])
        (self.objects / self.sha).write_bytes(b"broken")
        with self.assertRaises(WorkspaceError) as err:
            worker_view(self.inputs, self.objects, self.assets)
        self.assertEqual(err.exception.code, "task_drift")
        self.assertEqual(list(self.inputs.iterdir()), [])

    def runner(self):
        runs = ProjectRuns.__new__(ProjectRuns)
        runs.inputs = self.inputs
        runs.projects = SimpleNamespace(root=self.root)
        runs.job, runs.save, runs.pool, runs.audit = Mock(), Mock(), Mock(), Mock()
        runs.lock, runs.cancel, runs.finished = threading.RLock(), threading.Event(), threading.Event()
        runs.closed, runs.active, runs.owner, runs.rows = False, None, "fixture", []
        return runs

    def test_job_without_intake_clears_on_shutdown(self):
        runs = self.runner()
        clear_worker_view(self.inputs)
        (self.inputs / "earlier.bin").touch()
        row = dict(project="demo", action="run_program", run_id="a" * 32)

        def run(*args, relative, **kwargs):
            self.assertEqual(relative, ["images/bg.png"])
            self.assertEqual((self.inputs / relative[0]).read_bytes(), b"sprite")
            self.assertFalse((self.inputs / "earlier.bin").exists())
            runs.closed = True
            return dict(state="cancelled")

        runs.job.run.side_effect = run
        runs.execute(row, {}, "", None, self.assets)
        self.assertEqual(row["state"], "cancelled")
        self.assertTrue(runs.finished.is_set())
        self.assertEqual(list(self.inputs.iterdir()), [])
        runs.job.clear.assert_called_once()

    def test_failed_stop_never_clears_a_potentially_live_slot(self):
        runs = self.runner()
        runs.job.run.side_effect = OSError("worker")
        runs.job.stop.side_effect = RuntimeError("not stopped")
        row = dict(project="demo", action="run_program", run_id="a" * 32)
        with self.assertLogs(level="ERROR"):
            runs.execute(row, {}, "", None, self.assets)
        self.assertEqual(row["error"], "worker_cleanup_failed")
        self.assertTrue(runs.closed)
        self.assertTrue(runs.finished.is_set())
        runs.save.assert_called_once()
        runs.job.clear.assert_not_called()
        self.assertTrue((self.inputs / "images/bg.png").is_file())

    def test_first_receipt_uses_snapshot_then_replay_checks_live_revision(self):
        runs = self.runner()
        head = dict(revision=2, files={})
        runs.projects.snapshot = Mock(return_value=(head, {}, "base"))
        runs.projects.revision = Mock(return_value=3)
        args = ("run_program", 2, "", "f" * 16)
        receipt = runs.start(*args, project="demo", target="main.py")
        self.assertEqual(receipt["current_revision"], 2)
        self.assertEqual(receipt["revision_status"], "current")
        self.assertFalse({"owner", "key", "request"}.intersection(receipt))
        runs.projects.revision.assert_not_called()
        replay = runs.start(*args, project="demo", target="main.py")
        self.assertEqual(replay["revision_status"], "stale")
        self.assertEqual(replay["run_id"], receipt["run_id"])
        self.assertEqual(runs.get_run(receipt["run_id"], "demo"), replay)
        runs.projects.snapshot.assert_called_once()
        runs.pool.submit.assert_called_once()

    def test_unsupported_worker_rejects_before_start(self):
        runs = self.runner()
        runs.inputs = None
        head = dict(revision=0, files={}, attachments=self.assets)
        runs.projects.snapshot = Mock(return_value=(head, {}, "base"))
        with self.assertRaises(WorkspaceError) as err:
            runs.start("run_program", 0, "", "f" * 16, project="demo", target="main.py")
        self.assertEqual(err.exception.code, "attachments_unavailable")
        runs.pool.submit.assert_not_called()
        runs.save.assert_not_called()


class SourceAssets(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def archive(self, files):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            for name, raw in files.items():
                z.writestr(name, raw)
        data.seek(0)
        return data

    def test_private_names_and_content_reject_entire_import(self):
        for name, data in (("secrets.json", b"{}"), (".netrc", b"test"), ("dir/credentials.dat", b"\xff\x00"),
                           ("config.py", b'password = "fixture-only"'), ("auth.conf", b"api_key=fictional_value")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as stage:
                with self.assertRaises(WorkspaceError) as err:
                    unpack(self.archive({"main.py": b"pass", name: data}), Path(stage))
                self.assertEqual(err.exception.code, "upload_sensitive")
                self.assertNotIn("fixture-only", str(err.exception))

    def test_game_assets_and_raw_data_remain_distinct_on_export(self):
        files = {"index.html": b"ready", ".gitignore": b"*.bak\n", "src/main.js": b"play()",
                 "media/icon.png": b"\x89PNG\0", "level.bin": b"\x00\x01", "table.csv": b"a,b\r\n1,2\r\n"}
        tree, assets = unpack(self.archive(files), self.root)
        self.assertEqual(set(assets), {"media/icon.png", "level.bin"})
        self.assertEqual(tree["table.csv"], files["table.csv"])
        project = Projects.__new__(Projects)
        project.root = self.root
        objects = self.root / "demo" / "blobs"
        objects.mkdir(parents=True)
        for meta, source in assets.values():
            source.rename(objects / meta["sha256"])
        manifest = {name: meta for name, (meta, _) in assets.items()}
        manifest["private.bin"] = dict(relative=False, sha256="a" * 64, bytes=9)
        store = Mock()
        store.revisions = [{}]
        store.read_revision.return_value = tree
        record = dict(files={}, attachments=manifest)
        out = io.BytesIO()
        project._write_export("demo", 0, out, store, record, shared_source=True)
        with zipfile.ZipFile(out) as z:
            self.assertEqual({p: z.read(p) for p in z.namelist() if not p.endswith("/")}, files)
        # A legacy relative file must not bypass the new policy on re-publication.
        raw = b"password='fictional'"
        sha = hashlib.sha256(raw).hexdigest()
        (objects / sha).write_bytes(raw)
        manifest["config.py"] = dict(relative=True, bytes=len(raw), sha256=sha)
        with self.assertRaises(WorkspaceError) as err:
            project._write_export("demo", 0, io.BytesIO(), store, record, shared_source=True)
        self.assertEqual(err.exception.code, "upload_sensitive")
        private = io.BytesIO()
        project._write_export("demo", 0, private, store, record)
        with zipfile.ZipFile(private) as z:
            self.assertEqual(z.read("config.py"), raw)
