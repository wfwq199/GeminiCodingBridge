"""Local-only workstation framing, publication and catalog checks."""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from deploy.p43c import transfer
from gcb import capacity
from gcb.project_tree import project_zip
from tools import gcb_project as client


def frame(identity, payload):
    output = io.BytesIO()
    transfer.write_frame(output, identity, payload)
    return output.getvalue()


class Workstation(unittest.TestCase):
    def test_iap_target_explicit_and_safe(self):
        settings = {"GCB_GCLOUD_PROJECT": "fixture-project", "GCB_GCLOUD_ZONE": "us-west1-b",
                    "GCB_GCLOUD_INSTANCE": "fixture-vm"}
        with patch.object(os, "environ", settings):
            self.assertEqual(client.iap_target(), [
                "--project=fixture-project", "--zone=us-west1-b", "--tunnel-through-iap", "fixture-vm",
            ])

        with patch.object(client, "cloud_cli") as lookup, patch.object(client.subprocess, "Popen") as launch:
            for key in settings:
                for bad in (None, "", "--flag", "name other", "x&cmd", "x|cmd", "x%VAR%", "x\ncmd", "x" * 64):
                    env = settings.copy()
                    if bad is None:
                        del env[key]
                    else:
                        env[key] = bad
                    with self.subTest(key=key, bad=bad), patch.object(os, "environ", env):
                        with self.assertRaisesRegex(ValueError, key):
                            client.exchange(["archive", "sample", "0"])
            lookup.assert_not_called()
            launch.assert_not_called()

    def test_bounded_frames(self):
        data = bytes(range(256)) * 193
        raw = frame("export sample 7", data)
        self.assertTrue(raw.isascii())
        self.assertEqual(transfer.read_frame(io.BytesIO(raw.replace(b"\n", b"\r\n")), "export sample 7", len(data)), data)
        for invalid in (raw.replace(b"sample", b"alien"), raw + b"!", raw[:-1],
                        raw.replace(b"AAEC", b"AAED", 1), raw.replace(b"AAEC", b"&AEC", 1)):
            with self.assertRaises(ValueError):
                transfer.read_frame(io.BytesIO(invalid), "export sample 7", len(data))
        with self.assertRaises(ValueError):
            transfer.read_frame(io.BytesIO(raw), "export sample 7", len(data) - 1)

    def test_reject_command_paths(self):
        for parts in (["archive", "../x", "0"], ["clean-cache", "ok;id"], ["clean-artifact", "ok", "0", "path"],
                      ["export", "ok", "-1"], ["import", "ok name"], ["bogus", "ok"]):
            with self.assertRaises(ValueError):
                transfer.request_id(parts)

    def test_corrupt_download_and_concurrent_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "final.zip"
            payload = b"opaque data"
            args = ["artifact", "p", "0", "f" * 32, str(target), "--sha256"]

            def download(parts, *, destination):
                self.assertEqual(parts, args[:4])
                destination.write(payload)
                return hashlib.sha256(payload).hexdigest()

            with patch.object(client, "exchange", side_effect=download):
                with self.assertRaisesRegex(ValueError, "do not match"):
                    client.main(args + ["0" * 64])
                self.assertFalse(target.exists())
                with patch("builtins.print"):
                    client.main(args + [hashlib.sha256(payload).hexdigest()])
            self.assertEqual(target.read_bytes(), payload)
            target.write_bytes(b"original")
            with self.assertRaises(FileExistsError):
                client.save_new(target, b"unexpected")
            self.assertEqual(target.read_bytes(), b"original")
            self.assertEqual(list(Path(tmp).iterdir()), [target])


@unittest.skipUnless(sys.platform == "linux" and os.access("/var/lib", os.W_OK), "disposable Linux ext4 fixture")
class Catalog(unittest.TestCase):
    def setUp(self):
        from gcb.projects import Projects
        self.tmp = self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib", prefix="gcb-transfer-test-"))
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=self.tmp))
        self.projects = Path(self.tmp) / "projects"
        self.results = Path(self.tmp) / "results"
        for p in (self.projects, self.results):
            p.mkdir(mode=0o700)
        self.catalog = Projects(self.projects, lambda *unused: None)

    def call(self, parts, payload=None):
        identity = transfer.request_id(parts)
        source = io.BytesIO(frame(identity, payload) if payload is not None else b"")
        sink = io.BytesIO()
        transfer.exchange(parts, source, sink, project_root=self.projects, result_root=self.results)
        download = parts[0] in ("export", "artifact")
        sink.seek(0)
        raw = transfer.read_frame(sink, identity if download else "receipt " + identity, 2 * 1024**2)
        return raw if download else json.loads(raw)

    def test_archived_history_replay_and_slot(self):
        from gcb.errors import WorkspaceError
        original = project_zip({"app.py": b"before\n", "empty": None})
        self.assertEqual(self.call(["import", "p"], original)["zip_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(self.catalog.select("p"), {"selected": "p", "revision": 0})
        self.catalog.edit("p", 0, [dict(op="write", path="app.py", content="after\n")])
        self.assertEqual(self.catalog.select("p"), {"selected": "p", "revision": 1})
        newer = bytes(self.call(["export", "p", "1"]))
        for i in range(capacity.PROJECTS - 1):
            self.catalog.create(f"q{i}", original)
        with self.assertRaises(WorkspaceError) as before:
            self.catalog.create("last")
        self.assertEqual(before.exception.code, "edit_limit")
        with self.assertRaises(WorkspaceError) as stale:
            self.call(["archive", "p", "0"])
        self.assertEqual(stale.exception.code, "edit_conflict")
        receipt = self.call(["archive", "p", "1"])
        self.assertEqual(self.call(["archive", "p", "1"]), receipt)
        self.assertIsNone(self.catalog.listing()["selected"])
        self.assertEqual(self.call(["export", "p", "0"]), original)
        self.assertEqual(self.call(["export", "p", "1"]), newer)
        self.catalog.create("last")
        with self.assertRaises(WorkspaceError) as replay:
            self.catalog.create("p")
        self.assertEqual(replay.exception.code, "project_exists")

    def test_artifact_bound_to_manifest_and_selective_cleanup(self):
        project, run_id = "sample", "a" * 32
        result = self.results / project / run_id
        result.mkdir(parents=True)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as out:
            out.writestr("dist/sample.bin", bytes(range(256)))
        data = archive.getvalue()
        (result / "artifact.zip").write_bytes(data)
        meta = dict(project=project, revision=2, run_id=run_id, snapshot_sha256="b" * 64,
                    artifact_bytes=len(data), artifact_sha256=hashlib.sha256(data).hexdigest())
        manifest = json.dumps(meta).encode()
        (result / "manifest.json").write_bytes(manifest)
        (result / "sources.zip").write_bytes(b"captured sources")
        cache = result.parent / "cache"
        cache.mkdir()
        (cache / ("c" * 64 + ".tar")).write_bytes(b"cache")
        args = [project, "2", run_id]
        self.assertEqual(self.call(["artifact", *args]), data)
        with self.assertRaises(ValueError):
            self.call(["artifact", project, "3", run_id])
        (result / "artifact.zip").write_bytes(data[:-1] + b"x")
        with self.assertRaises(ValueError):
            self.call(["artifact", *args])
        self.assertEqual(self.call(["clean-cache", project])["removed_cache_entries"], 1)
        self.assertEqual(self.call(["clean-cache", project])["removed_cache_entries"], 0)
        self.assertTrue(self.call(["clean-artifact", *args])["removed_artifact"])
        self.assertFalse(self.call(["clean-artifact", *args])["removed_artifact"])
        self.assertEqual((result / "manifest.json").read_bytes(), manifest)
        self.assertEqual((result / "sources.zip").read_bytes(), b"captured sources")


if __name__ == "__main__":
    unittest.main()
