"""Test the Linux controller's fixed root-owned slots without starting a systemd unit."""
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform == "linux" and getattr(os, "geteuid", lambda: -1)() == 0,
                     "temporary root-owned Linux inodes")
class CommandTransportTests(unittest.TestCase):
    def setUp(self):
        from gcb.linux_job import LinuxJob
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for name in ("input.json", "cache.in", "cache.out", "artifact.out", "sources.out"):
            (self.root / name).touch()
        for name in ("stderr", "stdout"):
            os.mkfifo(self.root / name)
        self.output = self.root / "output"
        self.output.mkdir(mode=0o700)
        self.job = LinuxJob("unused-test-unit", self.root, development=True)
        self.target = dict(argv=["/bin/true"], cwd=".", artifact_dir="dist", reuse_cache=True)
        self.cached = self.root / "opaque-input"
        self.cached.write_bytes(b"opaque input")

    def run_state(self, status, *, cache_bytes=b"opaque output"):
        stopped = []
        def ctl(verb, *, deadline=None):
            self.assertEqual(verb, "start")
            self.assertIsNotNone(deadline)
            self.assertEqual((self.root / "cache.in").read_bytes(), b"opaque input")
            (self.root / "sources.out").write_bytes(b"source bytes")
            (self.root / "cache.out").write_bytes(cache_bytes)
        def stop():
            self.assertEqual(list(self.output.iterdir()), [])
            stopped.append(1)
        with patch.object(self.job, "ctl", ctl), patch.object(self.job, "stop", stop), \
                patch.object(self.job, "status", return_value={"InvocationID": "from-systemctl"} | status):
            result = self.job.run("run_command", {}, "", threading.Event(), target=self.target,
                                  exchange=self.output, cache=self.cached)
        self.assertEqual(stopped, [1])
        return result

    def test_opaque_transfer_missing_artifact_then_clear(self):
        status = dict(Result="success", SubState="exited", ExecMainCode="1", ExecMainStatus="0")
        result = self.run_state(status)
        self.assertEqual((result["state"], result["capture_state"], result["artifact_state"]),
                         ("succeeded", "captured", "missing"))
        self.assertEqual((self.output / "sources.zip").read_bytes(), b"source bytes")
        self.assertEqual((self.output / "cache.tar").read_bytes(), b"opaque output")
        self.job.clear()
        self.assertTrue(all((self.root / name).stat().st_size == 0 for name in
                            ("input.json", "cache.in", "cache.out", "artifact.out", "sources.out")))

    def test_partial_and_interrupted_outputs_are_discarded(self):
        status = dict(Result="success", SubState="exited", ExecMainCode="1", ExecMainStatus="0")
        result = self.run_state(status, cache_bytes=b"")
        self.assertEqual((result["state"], result["capture_state"]), ("error", "unavailable"))
        self.assertEqual(list(self.output.iterdir()), [])
        result = self.run_state(dict(Result="timeout"))
        self.assertEqual((result["state"], result["capture_state"]), ("timed_out", "unavailable"))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_rejected_optional_cache_preserves_validated_outputs_but_io_failure_still_aborts(self):
        from contextlib import nullcontext, redirect_stderr
        import io
        import tarfile
        from unittest.mock import Mock
        from deploy.p43c import terminal_worker as worker
        from gcb.command_results import verify_artifact
        from gcb.project_tree import read_zip

        supply = self.root / "supply"
        (supply / "npm-cache").mkdir(parents=True)
        libc = Mock()
        libc.prctl.return_value = 0
        for case in ("oversize", "missing_target", "disk"):
            work = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
            root = work / "project"
            root.mkdir()
            (root / "main.py").write_bytes(b"pass")

            def build(*args, **kwargs):
                (root / "dist").mkdir()
                (root / "dist/index.html").write_bytes(b"ok")
                if case == "missing_target":
                    (root / "node_modules/.bin").mkdir(parents=True)
                    (root / "node_modules/.bin/tool").symlink_to("../removed/cli")
                else:
                    (root / "node_modules").mkdir()
                    (root / "node_modules/large.dat").write_bytes(b"x" * 24000)
                return Mock(returncode=0)

            message = io.StringIO()
            fault = patch.object(worker, "store_cache", side_effect=OSError("disk")) if case == "disk" else nullcontext()
            with (patch.object(worker.ctypes, "CDLL", return_value=libc), patch.object(worker, "reap_descendants"),
                  patch.object(worker.subprocess, "run", side_effect=build) as execute,
                  patch.object(worker, "CACHE_LIMIT", 16000), fault, redirect_stderr(message)):
                result = worker.run_command(root, self.target, bridge=self.root, supply=supply)
            execute.assert_called_once()
            if case == "disk":
                self.assertIsNone(result)
                self.assertTrue(all((self.root / name).stat().st_size == 0
                                    for name in ("sources.out", "artifact.out", "cache.out")))
                continue
            self.assertEqual(result, 0)
            self.assertIn("Dependency cache not saved", message.getvalue())
            output = work / "received"
            output.mkdir(mode=0o700)
            self.assertEqual(self.job.collect(output, self.target)["capture_state"], "captured")
            self.assertEqual(read_zip((output / "sources.zip").read_bytes())[0], {"main.py": b"pass"})
            self.assertEqual(len(verify_artifact(output / "artifact.zip")), 64)
            with tarfile.open(output / "cache.tar") as z:
                self.assertEqual(z.getnames(), [])

    def test_command_publication_and_consumable_cache(self):
        import tarfile
        import zipfile
        from unittest.mock import Mock
        from gcb import command_results as cr

        results = cr.CommandResults.__new__(cr.CommandResults)
        results.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib")))
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=str(results.root)))
        results.supply = "fixture"
        files = {"main.py": b"pass"}
        directory = results.root / "demo" / "cache"
        directory.mkdir(parents=True)
        dest = directory / (cr.cache_key(files, results.supply) + ".tar")
        hits = []

        def capture(*args, exchange, cache, **kwargs):
            hits.append(cache.read_bytes() if cache else None)
            self.assertFalse(dest.exists())
            with zipfile.ZipFile(exchange / "sources.zip", "w") as z:
                z.writestr("main.py", files["main.py"])
            with zipfile.ZipFile(exchange / "artifact.zip", "w") as z:
                z.writestr("out.txt", b"build")
            with tarfile.open(exchange / "cache.tar", "w") as tar:
                if scenario != "empty":
                    tar.addfile(tarfile.TarInfo("node_modules/file"))
            return dict(state="succeeded", capture_state="captured", artifact_state="captured", exit_code=0)

        job = Mock(run=Mock(side_effect=capture))
        def execute(index):
            row = dict(project="demo", run_id=f"{index:032x}", revision=0, owner="test",
                       snapshot_sha256="a"*64, target=self.target)
            return results.execute(job, row, files, "", None, self.target)

        unlink, replace, rename = os.unlink, Path.replace, Path.rename
        failures = []

        def fail_cleanup(path, *args, **kwargs):
            if scenario == "cleanup" and Path(path).name == "sources.zip":
                failures.append("cleanup")
                raise OSError("busy")
            return unlink(path, *args, **kwargs)

        def fail_replace(path, target):
            if target == dest and scenario == "replace":
                failures.append("replace")
                raise OSError("cache update failed")
            return replace(path, target)

        def fail_rename(path, target):
            if path == dest:
                raise OSError("cannot take input")
            return rename(path, target)

        dest.write_bytes(b"old")
        with patch.object(Path, "rename", fail_rename):
            rejected = execute(0)
        self.assertEqual(rejected["error"], "cache_input_unavailable")
        self.assertFalse(rejected["command_started"])
        self.assertIn("reuse_cache=false", rejected["next"])
        job.run.assert_not_called()
        self.assertEqual(dest.read_bytes(), b"old")
        for index, scenario in enumerate(("empty", "replace", "cleanup", "success"), 1):
            with patch("os.unlink", fail_cleanup), patch.object(Path, "replace", fail_replace):
                result = execute(index)
            self.assertEqual(job.run.call_count, index)
            self.assertEqual(result["state"], "succeeded")
            self.assertEqual("cache_warning" in result, scenario == "replace")
            self.assertEqual(dest.exists(), scenario in ("cleanup", "success"))
            artifact = results.location("demo", f"{index:032x}") / "artifact.zip"
            self.assertEqual({p.name for p in artifact.parent.iterdir()}, {"manifest.json", "artifact.zip"})
            self.assertEqual(cr.verify_artifact(artifact), result["artifact_sha256"])
            manifest = results.manifest("demo", f"{index:032x}", "test")
            self.assertEqual(manifest["receipt"]["artifact_bytes"], artifact.stat().st_size)
            self.assertEqual(manifest["state"], result["state"])
        self.assertEqual(failures, ["replace", "cleanup"])
        leftovers = list(directory.parent.glob(".run-*"))
        self.assertEqual(len(leftovers), 1)
        foreign = directory.parent / ".run-abcdefgh"
        foreign.mkdir()
        (foreign / "keep").touch()
        linked = directory.parent / ".run-bad12345"
        (linked / "output").mkdir(parents=True)
        (linked / "output/artifact.zip").hardlink_to(artifact)
        legacy = directory.parent / ".run-old12345"
        legacy.mkdir()
        (legacy / "input.tar").hardlink_to(dest)
        with self.assertLogs("gcb.projects", "WARNING"):
            results.clean_scratch()
        self.assertFalse(leftovers[0].exists())
        self.assertTrue((foreign / "keep").is_file())
        self.assertTrue((linked / "output/artifact.zip").samefile(artifact))
        self.assertFalse(legacy.exists())
        self.assertTrue(artifact.is_file())
        self.assertEqual(hits[:3], [b"old", None, None])
        self.assertTrue(hits[-1])
        with patch.object(cr, "verify_artifact", side_effect=OSError("cannot read")):
            failed = execute(5)
        self.assertEqual(failed["error"], "capture_validation_failed")
        self.assertNotIn("artifact_sha256", failed)
        self.assertFalse(dest.exists())
        dest.mkdir()
        (dest / "keep").touch()
        self.assertEqual(execute(6)["error"], "cache_input_unavailable")
        self.assertTrue((dest / "keep").is_file())
        self.assertEqual(job.run.call_count, 5)

    def test_busy_idle_reservation_does_not_block_other_writers_or_discount_live_bytes(self):
        from gcb import capacity

        with (patch.dict(os.environ, GCB_CAPACITY_ROOT=str(self.root)),
              patch.object(capacity, "ENABLED", True), patch.object(capacity, "RESERVE", 10)):
            ledger = self.root / ".capacity"
            with capacity.reserve(self.root, 441):
                with capacity.reserve(self.root, 123):
                    pass
                stale, = ledger.glob("123-*")
                unlink = Path.unlink

                def deny(path, **kwargs):
                    if path == stale:
                        raise PermissionError("busy")
                    return unlink(path, **kwargs)

                with (patch.object(Path, "unlink", deny), self.assertLogs("gcb.capacity", "WARNING"),
                      patch.object(capacity, "require_free", wraps=capacity.require_free) as check):
                    with capacity.reserve(self.root, 222):
                        check.assert_called_once_with(self.root, 10 + 441 + 222)
                    self.assertTrue(stale.exists())
                with capacity.reserve(self.root, 1):
                    self.assertFalse(stale.exists())
                    self.assertEqual(len(list(ledger.iterdir())), 2)

    def test_capacity_releases_locks_even_when_reaping_fails(self):
        import fcntl
        from gcb import capacity

        with (patch.dict(os.environ, GCB_CAPACITY_ROOT=str(self.root)),
              patch.object(capacity, "ENABLED", True), patch.object(capacity, "RESERVE", 1)):
            with capacity.reserve(self.root, 1):
                pass
            ledger = self.root / ".capacity"
            with patch.object(Path, "unlink", side_effect=OSError("busy")), self.assertRaises(OSError):
                with capacity.reserve(self.root, 2):
                    self.fail("unreaped admission")
            fd = os.open(ledger, os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            with capacity.reserve(self.root, 3):
                self.assertEqual(len(list(ledger.iterdir())), 1)

    def test_startup_rejects_incorrect_unit_backstop(self):
        from gcb import capacity
        from gcb.errors import JobStartupError
        with patch.object(self.job, "ctl", return_value="RuntimeMaxUSec=infinity\nPrivateNetwork=yes\nKillMode=control-group"), \
                patch.object(self.job, "run") as run, self.assertRaises(JobStartupError):
            self.job.check_isolation(self.root if capacity.ENABLED else None)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
