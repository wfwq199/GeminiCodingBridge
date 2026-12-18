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

    def test_startup_rejects_incorrect_unit_backstop(self):
        from gcb import capacity
        from gcb.errors import JobStartupError
        with patch.object(self.job, "ctl", return_value="RuntimeMaxUSec=infinity\nPrivateNetwork=yes\nKillMode=control-group"), \
                patch.object(self.job, "run") as run, self.assertRaises(JobStartupError):
            self.job.check_isolation(self.root if capacity.ENABLED else None)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
